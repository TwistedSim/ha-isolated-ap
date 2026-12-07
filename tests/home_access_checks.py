"""Routed trusted LAN access with a Docker-style FORWARD DROP policy."""

import socket
import struct

from main import Runtime
import home_routing
from test_configuration import Config, options
from packet_checks import run, mac, send, listener, ipv4_packet, observe, checksum


def tcp_packet(source, destination, sport, dport, reply=False):
    src, dst = socket.inet_aton(source), socket.inet_aton(destination)
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 2000 if reply else 1000,
                      1001 if reply else 0, 5 << 4, 0x12 if reply else 0x02, 4096, 0, 0)
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 1, 0, 64, 6, 0, src, dst)
    return header[:10] + struct.pack("!H", checksum(header)) + header[12:] + tcp


def check_home_access(folder):
    run("ip", "address", "del", "10.10.10.3/24", "dev", "uplink0")
    run("ip", "link", "add", "home0", "type", "veth", "peer", "name", "homepeer")
    for interface in ("home0", "homepeer"):
        run("ip", "link", "set", interface, "up")
    run("ip", "address", "add", "10.10.10.3/24", "dev", "home0")
    for subnet in ("10.20.20.0/24", "10.30.30.0/24"):
        run("ip", "route", "add", subnet, "dev", "home0")
    hardware = ":".join(f"{b:02x}" for b in mac("homepeer"))
    for address in ("10.10.10.20", "10.20.20.20", "10.30.30.20"):
        run("ip", "neighbor", "add", address, "lladdr", hardware,
            "dev", "home0", "nud", "permanent")
    raw = options()
    raw["trusted_networks"] = ["10.10.10.0/24", "10.20.20.0/24"]
    # The synthetic veth represents an Ethernet ingress.
    runtime = Runtime(Config.parse(raw))
    from unittest.mock import patch
    def command(*args, **kwargs):
        if args[0] == "nmcli":
            return type("Result", (), {"stdout": "ethernet"})()
        return Runtime.command(*args, **kwargs)
    with patch.object(runtime, "command", side_effect=command):
        runtime.resolve_ingress_interface()
    config = runtime.config
    path = folder / "home-access.nft"
    path.write_text(config.firewall())
    run("nft", "--check", "--file", str(path))
    run("nft", "--file", str(path))
    run("iptables-nft", "-P", "FORWARD", "DROP")
    run("iptables-nft", "-N", "DOCKER-USER")
    run("iptables-nft", "-A", "FORWARD", "-j", "DOCKER-USER")
    run("iptables-nft", "-A", "DOCKER-USER", "-m", "comment", "--comment", "unrelated-rule", "-j", "RETURN")
    home_routing.install(config, Runtime.command)
    with listener("client0") as client, listener("homepeer") as home:
        for index, source in enumerate(("10.10.10.20", "10.20.20.20")):
            sport = 41000 + index
            send("homepeer", "home0", ipv4_packet(source, "10.42.0.20", sport, 9999))
            assert observe(client, source, "10.42.0.20", sport, 9999), f"Home UDP request blocked: {source}"
            send("client0", "wlan0", ipv4_packet("10.42.0.20", source, 9999, sport))
            assert observe(home, "10.42.0.20", source, 9999, sport), f"UDP reply blocked: {source}"
            sport = 42000 + index
            send("homepeer", "home0", tcp_packet(source, "10.42.0.20", sport, 9999))
            assert observe(client, source, "10.42.0.20", sport, 9999, protocol=6), f"Home TCP SYN blocked: {source}"
            send("client0", "wlan0", tcp_packet("10.42.0.20", source, 9999, sport, reply=True))
            assert observe(home, "10.42.0.20", source, 9999, sport, protocol=6), f"TCP SYN/ACK blocked: {source}"
            send("client0", "wlan0", ipv4_packet("10.42.0.20", source, 43000 + index, 9999))
            assert not observe(home, "10.42.0.20", source, 43000 + index, 9999), "AP initiated a new home connection"
        send("homepeer", "home0", ipv4_packet("10.30.30.20", "10.42.0.20", 44000, 9999))
        assert not observe(client, "10.30.30.20", "10.42.0.20", 44000, 9999), "Untrusted home subnet gained access"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as local:
            local.bind(("10.42.0.1", 45000))
            local.settimeout(1)
            local.sendto(b"HOST", ("10.42.0.20", 9999))
            assert observe(client, "10.42.0.1", "10.42.0.20", 45000, 9999), "HA host could not initiate"
            send("client0", "wlan0", ipv4_packet("10.42.0.20", "10.42.0.1", 9999, 45000))
            assert local.recv(4096) == b"AP-TEST", "HA host did not receive reply"
    home_routing.remove(Runtime.command)
    assert not home_routing.inspect(Runtime.command)[1], "Owned compatibility chain leaked after cleanup"
    assert "unrelated-rule" in run("iptables-nft", "-S", "DOCKER-USER").stdout, "Cleanup modified unrelated Docker rules"
    run("nft", "delete", "table", "inet", "isolated_wifi_ap")
    print("PASS: both trusted /24s can initiate TCP/UDP under Docker-style FORWARD DROP; replies pass; AP-initiated and untrusted access blocked; HA host works; unrelated Docker rule preserved")


def check_vpn_access(folder):
    # Emulate the source/interface seen by the HA host after the Community
    # WireGuard app's default NAT, not WireGuard cryptography itself.
    run("ip", "link", "add", "vpnbr", "type", "bridge")
    run("ip", "link", "add", "vpnport", "type", "veth", "peer", "name", "vpnpeer")
    run("ip", "link", "set", "vpnport", "master", "vpnbr")
    for interface in ("vpnbr", "vpnport", "vpnpeer"):
        run("ip", "link", "set", interface, "up")
    run("ip", "address", "add", "172.28.10.1/24", "dev", "vpnbr")
    hardware = ":".join(f"{b:02x}" for b in mac("vpnpeer"))
    run("ip", "neighbor", "add", "172.28.10.7", "lladdr", hardware,
        "dev", "vpnbr", "nud", "permanent")
    raw = options()
    raw["trusted_networks"] = ["172.28.10.7/32"]
    runtime = Runtime(Config.parse(raw))
    runtime.resolve_ingress_interface()
    config = runtime.config
    assert config.ingress_interface == "vpnbr", "VPN bridge auto-detection failed"
    path = folder / "vpn-access.nft"
    path.write_text(config.firewall())
    run("nft", "--check", "--file", str(path))
    run("nft", "--file", str(path))
    home_routing.install(config, Runtime.command)
    with listener("client0") as client, listener("vpnpeer") as vpn:
        send("vpnpeer", "vpnbr", ipv4_packet("172.28.10.7", "10.42.0.20", 46000, 9999))
        assert observe(client, "172.28.10.7", "10.42.0.20", 46000, 9999), "NATed VPN UDP request blocked"
        send("client0", "wlan0", ipv4_packet("10.42.0.20", "172.28.10.7", 9999, 46000))
        assert observe(vpn, "10.42.0.20", "172.28.10.7", 9999, 46000), "VPN UDP return path blocked"
        send("vpnpeer", "vpnbr", tcp_packet("172.28.10.7", "10.42.0.20", 46001, 9999))
        assert observe(client, "172.28.10.7", "10.42.0.20", 46001, 9999, protocol=6), "VPN TCP SYN blocked"
        send("client0", "wlan0", tcp_packet("10.42.0.20", "172.28.10.7", 9999, 46001, reply=True))
        assert observe(vpn, "10.42.0.20", "172.28.10.7", 9999, 46001, protocol=6), "VPN TCP SYN/ACK blocked"
        send("vpnpeer", "vpnbr", ipv4_packet("172.28.10.8", "10.42.0.20", 46002, 9999))
        assert not observe(client, "172.28.10.8", "10.42.0.20", 46002, 9999), "Untrusted add-on gained access"
        send("client0", "wlan0", ipv4_packet("10.42.0.20", "172.28.10.7", 46003, 9999))
        assert not observe(vpn, "10.42.0.20", "172.28.10.7", 46003, 9999), "Device initiated a new VPN-container connection"
    home_routing.remove(Runtime.command)
    run("nft", "delete", "table", "inet", "isolated_wifi_ap")
    print("PASS: NATed VPN container /32 over auto-detected real bridge: TCP/UDP requests and replies pass; other add-on and device-initiated traffic blocked")
