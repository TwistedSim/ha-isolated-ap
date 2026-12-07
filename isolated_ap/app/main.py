"""HAOS AP supervisor with journaled interface state and scoped firewall rules."""

import fcntl
from dataclasses import replace
import ipaddress
import json
import logging
import os
from pathlib import Path
import pwd
import re
import signal
import shutil
import socket
import subprocess
import sys
import time

from configuration import Config, ConfigError, OWNER, TABLE, require
import home_routing


LOG = logging.getLogger("isolated-ap")


class Runtime:
    def __init__(self, config, data=Path("/data"), run=Path("/run/isolated-ap")):
        self.config = config
        self.data, self.run_dir = data, run
        self.state_path = data / "network-state.json"
        self.state = None
        self.children = []
        self.stopping = False
        self.firewall_installed = False
        self.lock = None

    @staticmethod
    def command(*args, check=True, input_text=None):
        result = subprocess.run(args, input=input_text, text=True, capture_output=True, timeout=15)
        if check and result.returncode:
            # Commands never contain passwords or daemon configuration contents.
            raise RuntimeError(f"{args[0]} failed: {result.stderr.strip() or result.stdout.strip()}")
        return result

    def json_command(self, *args):
        return json.loads(self.command(*args).stdout)

    def stop(self, *_):
        self.stopping = True

    def lock_data(self):
        self.data.mkdir(parents=True, exist_ok=True)
        self.lock = (self.data / "runtime.lock").open("a")
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("another AP supervisor is already running") from None
        self.run_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        # DHCP's unprivileged user may traverse only to its lease subdirectory.
        # The generated configuration files remain root-only.
        user = pwd.getpwnam("dnsmasq")
        os.chown(self.run_dir, 0, user.pw_gid)
        os.chmod(self.run_dir, 0o710)

    def own_table_exists(self):
        # Listing all tables distinguishes a missing table from a permissions failure.
        tables = self.json_command("nft", "-j", "list", "tables")["nftables"]
        exists = any(t.get("table", {}).get("family") == "inet"
                     and t.get("table", {}).get("name") == TABLE for t in tables)
        if exists:
            contents = self.json_command("nft", "-j", "list", "table", "inet", TABLE)
            metadata = next(t["table"] for t in contents["nftables"] if "table" in t)
            require(metadata.get("comment") == OWNER,
                    "firewall table name is already used by another application")
        return exists

    def default_routes(self):
        return self.json_command("ip", "-j", "-4", "route", "show", "default")

    def interface_info(self, interface):
        require(bool(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", interface))
                and interface != "lo", "invalid interface in network state")
        info = self.command("iw", "dev", interface, "info").stdout
        require(re.search(r"\bwiphy\s+\d+", info), "selected interface is not a Wi-Fi interface")
        return info

    def resolve_ingress_interface(self):
        """Resolve trusted ingress/return paths, including a NATed VPN container."""
        c = self.config
        devices = []
        for subnet in c.trusted_networks:
            # /32 sources represent one VPN add-on, not its next container IP.
            destination = next(iter(subnet.hosts()))
            routes = self.json_command("ip", "-j", "-4", "route", "get", str(destination))
            require(routes and bool(routes[0].get("dev")), "trusted source has no return route")
            devices.append(routes[0]["dev"])
        require(bool(devices), "trusted ingress resolution requires trusted networks")
        interface = devices[0]
        require(interface not in ("lo", c.interface) and all(dev == interface for dev in devices),
                "all trusted sources must share one ingress interface; use separate configurations for different paths")
        link = self.json_command("ip", "-d", "-j", "link", "show", "dev", interface)[0]
        kind = link.get("linkinfo", {}).get("info_kind")
        if kind not in ("bridge", "wireguard"):
            nm_kind = self.command("nmcli", "-g", "GENERAL.TYPE", "device", "show", interface).stdout.strip()
            require(nm_kind == "ethernet", "trusted ingress must be Ethernet, a host bridge, or WireGuard")
        require("UP" in link.get("flags", []), "trusted ingress interface must be up")
        self.config = replace(c, ingress_interface=interface)
        LOG.info("Trusted ingress resolved to %s", interface)

    def preflight(self):
        c = self.config
        info = self.interface_info(c.interface)
        require(re.search(r"^\s*type managed\s*$", info, re.MULTILINE),
                "Wi-Fi interface must be an unused managed/station interface")
        phy = re.search(r"\bwiphy\s+(\d+)", info).group(1)
        modes = self.command("iw", "phy", f"phy{phy}", "info").stdout
        require(re.search(r"^\s*\* AP\s*$", modes, re.MULTILINE),
                "Wi-Fi hardware/driver does not advertise AP mode")
        defaults = self.default_routes()
        require(defaults and all(r.get("dev") != c.interface for r in defaults),
                "an Ethernet default route is required; Wi-Fi cannot be the uplink")
        for route in defaults:
            uplink = route.get("dev")
            require(bool(uplink), "default route has no interface")
            kind = self.command("nmcli", "-g", "GENERAL.TYPE", "device", "show", uplink).stdout.strip()
            require(kind == "ethernet", "default-route interface must be Ethernet")
        if c.trusted_networks:
            self.resolve_ingress_interface()
            c = self.config
            require(Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() == "1",
                    "host IPv4 forwarding must already be enabled for trusted home access")
        addresses = self.json_command("ip", "-j", "address", "show")
        local_dns = set()
        for link in addresses:
            if link["ifname"] == c.interface:
                require("master" not in link, "Wi-Fi interface must not be bridged")
                require(not any(a["family"] == "inet" for a in link.get("addr_info", [])),
                        "Wi-Fi has an IPv4 address; disconnect its existing connection first")
            else:
                for a in link.get("addr_info", []):
                    if a["family"] == "inet":
                        network = ipaddress.IPv4Interface(f'{a["local"]}/{a["prefixlen"]}').network
                        require(not c.gateway.network.overlaps(network),
                                "AP subnet overlaps another host interface")
                        if a.get("scope") == "global":
                            local_dns.add(ipaddress.IPv4Address(a["local"]))
        require(set(c.dns_servers) <= local_dns,
                "dns_servers must be IPv4 addresses assigned to this HA host (use its Ethernet IP)")
        for route in self.json_command("ip", "-j", "-4", "route", "show", "table", "all"):
            destination = route.get("dst", "default")
            if destination != "default":
                try:
                    network = ipaddress.ip_network(destination, strict=False)
                except ValueError:
                    continue
                require(not c.gateway.network.overlaps(network),
                        "AP subnet overlaps an existing host route")
        managed = self.command("nmcli", "-g", "GENERAL.NM-MANAGED", "device", "show", c.interface).stdout.strip()
        require(managed in ("yes", "no"), "cannot determine NetworkManager management state")
        state = self.command("nmcli", "-g", "GENERAL.STATE", "device", "show", c.interface).stdout.strip()
        require(not re.match(r"(?:[4-9]\d|1\d\d)\b", state),
                "Wi-Fi connection is active or activating; disconnect it first")
        link = self.json_command("ip", "-j", "link", "show", "dev", c.interface)[0]
        require("master" not in link, "Wi-Fi interface must not be bridged")
        # Refuse to start alongside another DHCP server on the AP interface.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, c.interface.encode() + b"\0")
            probe.bind(("0.0.0.0", 67))
        return {"version": 1, "interface": c.interface, "gateway": str(c.gateway),
                "managed": managed == "yes", "up": "UP" in link["flags"]}

    def save_state(self, state):
        temporary = self.state_path.with_suffix(".tmp")
        with temporary.open("w", encoding="utf-8") as stream:
            os.chmod(temporary, 0o600)
            json.dump(state, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, self.state_path)
        directory = os.open(self.data, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        self.state = state

    def read_state(self):
        if not self.state_path.exists():
            return None
        state = json.loads(self.state_path.read_text())
        require(isinstance(state, dict) and state.get("version") == 1
                and set(state) == {"version", "interface", "gateway", "managed", "up"},
                "invalid saved network state; manual recovery is required")
        require(type(state["managed"]) is bool and type(state["up"]) is bool,
                "invalid saved interface flags")
        ipaddress.IPv4Interface(state["gateway"])
        self.interface_info(state["interface"])
        return state

    def restore(self):
        state = self.state
        if state is None:
            return
        interface = state["interface"]
        require(not any(r.get("dev") == interface for r in self.default_routes()),
                "refusing recovery: saved Wi-Fi interface is now the default route")
        # Keep the firewall until the AP interface is safely down. On any failure,
        # leave the state journal and protective firewall for the next recovery.
        self.command("ip", "link", "set", "dev", interface, "down")
        self.command("iw", "dev", interface, "set", "type", "managed")
        addresses = self.json_command("ip", "-j", "-4", "address", "show", "dev", interface)
        gateway = ipaddress.IPv4Interface(state["gateway"])
        for link in addresses:
            for a in link.get("addr_info", []):
                if a["local"] == str(gateway.ip) and a["prefixlen"] == gateway.network.prefixlen:
                    self.command("ip", "address", "del", str(gateway), "dev", interface)
        home_routing.remove(self.command)
        if self.own_table_exists():
            self.command("nft", "delete", "table", "inet", TABLE)
        self.firewall_installed = False
        self.command("nmcli", "device", "set", interface, "managed", "yes" if state["managed"] else "no")
        if state["up"]:
            self.command("ip", "link", "set", "dev", interface, "up")
        self.state_path.unlink()
        self.state = None

    def render(self):
        # /data may be root-only on HAOS. Keep live leases in a traversable
        # runtime directory, then persist them as root after a clean shutdown.
        lease_dir = self.run_dir / "dhcp"
        lease_dir.mkdir(mode=0o700, exist_ok=True)
        user = pwd.getpwnam("dnsmasq")
        os.chown(lease_dir, user.pw_uid, user.pw_gid)
        os.chmod(lease_dir, 0o700)
        lease_file = lease_dir / "leases"
        saved_leases = self.data / "dhcp-leases"
        if saved_leases.exists():
            shutil.copyfile(saved_leases, lease_file)
        if lease_file.exists():
            os.chown(lease_file, user.pw_uid, user.pw_gid)
            os.chmod(lease_file, 0o600)
        files = {"hostapd.conf": self.config.hostapd(),
                 "dhcp.conf": self.config.dhcp(lease_file),
                 "firewall.nft": self.config.firewall()}
        for name, content in files.items():
            path = self.run_dir / name
            path.write_text(content)
            os.chmod(path, 0o600)
        self.command("dnsmasq", "--test", f"--conf-file={self.run_dir / 'dhcp.conf'}")

    def persist_leases(self):
        live = self.run_dir / "dhcp" / "leases"
        if live.exists():
            temporary = self.data / "dhcp-leases.tmp"
            with temporary.open("wb") as stream:
                os.chmod(temporary, 0o600)
                stream.write(live.read_bytes())
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.data / "dhcp-leases")

    def start_child(self, name, args):
        process = subprocess.Popen(args, start_new_session=True)
        self.children.append((name, process))
        return process

    def stop_children(self):
        # Stop hostapd first so clients disconnect before network cleanup.
        for _, process in reversed(self.children):
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
        deadline = time.monotonic() + 5
        for _, process in self.children:
            try:
                process.wait(timeout=max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=2)

    def serve(self):
        c = self.config
        self.lock_data()
        own_table = self.own_table_exists()
        self.state = self.read_state()
        if self.state:
            LOG.warning("Recovering network state from an interrupted run")
            self.restore()
        else:
            require(not own_table, "orphaned AP firewall without state journal; inspect before starting")
        state = self.preflight()
        c = self.config
        self.render()
        # Validate firewall syntax before changing interface state.
        self.command("nft", "--check", "--file", str(self.run_dir / "firewall.nft"))
        if self.stopping:
            return
        self.save_state(state)
        try:
            self.command("nmcli", "device", "set", c.interface, "managed", "no")
            self.command("ip", "link", "set", "dev", c.interface, "down")
            # Install all IPv4/IPv6 restrictions atomically before enabling the AP.
            self.command("nft", "--file", str(self.run_dir / "firewall.nft"))
            self.firewall_installed = True
            home_routing.install(c, self.command)
            self.command("ip", "address", "add", str(c.gateway), "dev", c.interface)
            self.command("ip", "link", "set", "dev", c.interface, "up")
            self.start_child("DHCP", ["dnsmasq", "--keep-in-foreground",
                                      f"--conf-file={self.run_dir / 'dhcp.conf'}"])
            self.start_child("Wi-Fi AP", ["hostapd", str(self.run_dir / "hostapd.conf")])
            LOG.info("Starting AP on %s (%s). Trusted home networks: %s. DNS is external.",
                     c.interface, c.gateway, ", ".join(map(str, c.trusted_networks)) or "none")
            # Never claim readiness solely because the hostapd process was spawned.
            ready = False
            deadline = time.monotonic() + 20
            last_firewall_check = 0
            while not self.stopping:
                for name, child in self.children:
                    if child.poll() is not None:
                        raise RuntimeError(f"{name} exited with status {child.returncode}")
                now = time.monotonic()
                if now - last_firewall_check >= 5:
                    require(self.own_table_exists(), "AP firewall disappeared; stopping Wi-Fi")
                    last_firewall_check = now
                if not ready:
                    output = self.interface_info(c.interface)
                    if re.search(r"^\s*type AP\s*$", output, re.MULTILINE):
                        ready = True
                        LOG.info("Wi-Fi interface entered AP mode; check hostapd's AP-ENABLED log before connecting")
                    elif now > deadline:
                        raise RuntimeError("Wi-Fi did not enter AP mode within 20 seconds")
                time.sleep(0.5)
        finally:
            try:
                self.stop_children()
                self.persist_leases()
            finally:
                self.restore()


def main():
    os.umask(0o077)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    runtime = None
    try:
        config = Config.parse(json.loads(Path("/data/options.json").read_text()))
        runtime = Runtime(config)
        signal.signal(signal.SIGTERM, runtime.stop)
        signal.signal(signal.SIGINT, runtime.stop)
        runtime.serve()
    except (ConfigError, RuntimeError, OSError, ValueError, subprocess.SubprocessError) as error:
        LOG.error("AP stopped: %s", error)
        return 1
    finally:
        if runtime:
            for name in ("hostapd.conf", "dhcp.conf"):
                (runtime.run_dir / name).unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
