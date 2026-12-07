"""Real packet tests in the disposable network-none container only.

Veth peers emulate clients and a Docker backend without requiring privileged
containers, additional network namespaces, host networking, or a real radio.
"""

import select
import json
import socket
import struct
import subprocess
import time
import tempfile
from pathlib import Path

from main import Runtime


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True)


def forwarding_drops():
    data = json.loads(run("nft", "-j", "list", "chain", "inet", "isolated_wifi_ap", "ap_forward_in").stdout)
    packets = 0
    for item in data["nftables"]:
        expressions = item.get("rule", {}).get("expr", [])
        if any("drop" in expr for expr in expressions):
            packets += sum(expr.get("counter", {}).get("packets", 0) for expr in expressions)
    return packets


def checksum(data):
    data += b"\0" * (len(data) % 2)
    value = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while value >> 16:
        value = (value & 0xffff) + (value >> 16)
    return (~value) & 0xffff


def mac(interface):
    with open(f"/sys/class/net/{interface}/address") as stream:
        return bytes.fromhex(stream.read().strip().replace(":", ""))


def ipv4_packet(source, destination, sport, dport, payload=b"AP-TEST"):
    src, dst = socket.inet_aton(source), socket.inet_aton(destination)
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, src, dst)
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header + udp


def ipv6_packet(source, destination, sport, dport):
    src, dst = socket.inet_pton(socket.AF_INET6, source), socket.inet_pton(socket.AF_INET6, destination)
    udp = struct.pack("!HHHH", sport, dport, 12, 0) + b"TEST"
    pseudo = src + dst + struct.pack("!I3xB", len(udp), 17)
    udp = udp[:6] + struct.pack("!H", checksum(pseudo + udp) or 0xffff) + udp[8:]
    return struct.pack("!IHBB16s16s", 6 << 28, len(udp), 17, 64, src, dst) + udp


def send(peer, destination_interface, packet, ipv6=False):
    frame = mac(destination_interface) + mac(peer) + (b"\x86\xdd" if ipv6 else b"\x08\x00") + packet
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sender:
        sender.bind((peer, 0))
        sender.send(frame)


def listener(interface):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
    sock.bind((interface, 0))
    return sock


def observe(sock, source, destination, sport, dport, timeout=0.3, protocol=17):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not select.select([sock], [], [], max(0, deadline - time.monotonic()))[0]:
            return False
        frame = sock.recv(65535)
        if len(frame) < 42 or frame[12:14] != b"\x08\x00" or frame[23] != protocol:
            continue
        offset = 14 + (frame[14] & 15) * 4
        actual_src = socket.inet_ntoa(frame[26:30])
        actual_dst = socket.inet_ntoa(frame[30:34])
        actual_ports = struct.unpack("!HH", frame[offset:offset + 4])
        if (actual_src, actual_dst, *actual_ports) == (source, destination, sport, dport):
            return True
    return False


def check_dhcp_service(config):
    # Separate run/data paths reproduce a root-only HAOS /data directory.
    with tempfile.TemporaryDirectory() as data, tempfile.TemporaryDirectory() as runtime_dir:
        runtime = Runtime(config, Path(data), Path(runtime_dir))
        runtime.lock_data()
        runtime.render()
        log = Path(data) / "dhcp.log"
        with log.open("w") as output:
            daemon = subprocess.Popen(["dnsmasq", "--keep-in-foreground",
                                       f"--conf-file={Path(runtime_dir) / 'dhcp.conf'}"],
                                      stdout=output, stderr=output)
            try:
                time.sleep(0.2)
                assert daemon.poll() is None, log.read_text()
                # A DHCP-only service must leave DNS ports available.
                for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                    with socket.socket(socket.AF_INET, kind) as probe:
                        probe.bind(("10.42.0.1", 53))
                hardware = mac("client0")
                transaction = 0x1234abcd
                bootp = struct.pack("!BBBBIHH4s4s4s4s16s64s128s",
                                    1, 1, 6, 0, transaction, 0, 0x8000,
                                    b"\0" * 4, b"\0" * 4, b"\0" * 4, b"\0" * 4,
                                    hardware + b"\0" * 10, b"\0" * 64, b"\0" * 128)
                discover = bootp + b"\x63\x82\x53\x63\x35\x01\x01\x37\x03\x01\x03\x06\xff"
                offered = None
                with listener("client0") as client:
                    send("client0", "wlan0", ipv4_packet("0.0.0.0", "255.255.255.255", 68, 67, discover))
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline:
                        if not select.select([client], [], [], 0.2)[0]:
                            continue
                        frame = client.recv(65535)
                        if len(frame) < 282 or frame[23] != 17:
                            continue
                        offset = 14 + (frame[14] & 15) * 4
                        if struct.unpack("!HH", frame[offset:offset + 4]) != (67, 68):
                            continue
                        message = frame[offset + 8:]
                        if message[:1] == b"\x02" and struct.unpack("!I", message[4:8])[0] == transaction:
                            offered = message
                            break
                assert offered is not None, "DHCP server did not offer a lease: " + log.read_text()
                dhcp_options = {}
                offset = 240
                while offset < len(offered):
                    code = offered[offset]
                    offset += 1
                    if code == 255:
                        break
                    if code == 0:
                        continue
                    size = offered[offset]
                    offset += 1
                    dhcp_options[code] = offered[offset:offset + size]
                    offset += size
                assert dhcp_options.get(53) == b"\x02", "expected DHCP OFFER"
                assert dhcp_options.get(6) == socket.inet_aton("10.10.10.3"), "DHCP announced wrong DNS"
                assert dhcp_options.get(3) == socket.inet_aton("10.42.0.1"), "DHCP announced wrong router"
            finally:
                daemon.terminate()
                daemon.wait(timeout=5)
                runtime.persist_leases()
                if runtime.lock:
                    runtime.lock.close()
        assert (Path(data) / "dhcp-leases").exists(), "DHCP leases were not saved"
    print("PASS: real DHCP OFFER advertises external DNS; no DNS listener; root-only data directory works")


def udp_delivered(source, destination, sport, dport, expected=True):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("0.0.0.0", dport))
        server.settimeout(0.3)
        send("client0", "wlan0", ipv4_packet(source, destination, sport, dport))
        try:
            received = server.recvfrom(4096)[0] == b"AP-TEST"
        except socket.timeout:
            received = False
        assert received == expected, f"delivery {destination}:{dport}: expected {expected}, got {received}"


def check_packets(config, folder):
    # Never called until the outer runner verifies that only loopback exists.
    # Only disposable veth/dummy interfaces inside this container are modified.
    run("ip", "link", "set", "lo", "up")
    run("ip", "link", "add", "wlan0", "type", "veth", "peer", "name", "client0")
    run("ip", "link", "add", "bridge0", "type", "veth", "peer", "name", "backend0")
    run("ip", "link", "add", "uplink0", "type", "dummy")
    for interface in ("wlan0", "client0", "bridge0", "backend0", "uplink0"):
        run("ip", "link", "set", interface, "up")
    for address, interface in (("10.42.0.1/24", "wlan0"),
                               ("10.10.10.3/24", "uplink0"),
                               ("172.28.20.1/24", "bridge0")):
        run("ip", "address", "add", address, "dev", interface)
    run("ip", "-6", "address", "add", "fd99::1/64", "dev", "wlan0", "nodad")
    for address, interface, peer in (("10.42.0.20", "wlan0", "client0"),
                                    ("172.28.20.2", "bridge0", "backend0")):
        hardware = ":".join(f"{byte:02x}" for byte in mac(peer))
        run("ip", "neighbor", "add", address, "lladdr", hardware, "dev", interface, "nud", "permanent")
    run("ip", "route", "add", "default", "via", "172.28.20.2", "dev", "bridge0")
    path = folder / "packets.nft"
    path.write_text(config.firewall())
    run("nft", "--file", str(path))
    udp_delivered("10.42.0.20", "10.42.0.1", 40001, 1883)
    udp_delivered("10.42.0.20", "10.42.0.1", 40002, 8123, expected=False)
    udp_delivered("10.42.0.20", "10.10.10.3", 40003, 53)
    udp_delivered("10.42.0.20", "10.42.0.1", 68, 67)
    udp_delivered("0.0.0.0", "255.255.255.255", 68, 67)
    udp_delivered("10.10.10.99", "10.42.0.1", 40005, 1883, expected=False)
    print("PASS: permitted host service, host DNS and DHCP; denied host UI and spoofed client source")

    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as ipv6_server:
        ipv6_server.bind(("::", 1883))
        ipv6_server.settimeout(0.3)
        send("client0", "wlan0", ipv6_packet("fd99::20", "fd99::1", 40006, 1883), ipv6=True)
        try:
            ipv6_server.recv(4096)
        except socket.timeout:
            pass
        else:
            raise AssertionError("IPv6 host access was not blocked")
    print("PASS: IPv6 host service access blocked")

    # Emulate Docker publishing DNS and another, unapproved host port. Tests use
    # UDP to exercise real conntrack/DNAT in both directions without a mock broker.
    nat = folder / "docker-like.nft"
    nat.write_text("""table ip docker_like {
      chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        ip daddr 10.10.10.3 udp dport 53 dnat to 172.28.20.2:53
        ip daddr 10.42.0.1 udp dport 8123 dnat to 172.28.20.2:8123
        ip daddr 10.42.0.1 udp dport 1883 dnat to 172.28.20.2:1883
      }
    }
    """)
    run("nft", "--file", str(nat))
    with listener("backend0") as backend, listener("client0") as client:
        send("client0", "wlan0", ipv4_packet("10.42.0.20", "10.10.10.3", 40100, 53))
        assert observe(backend, "10.42.0.20", "172.28.20.2", 40100, 53), "Docker-published DNS was blocked"
        send("backend0", "bridge0", ipv4_packet("172.28.20.2", "10.42.0.20", 53, 40100))
        assert observe(client, "10.10.10.3", "10.42.0.20", 53, 40100), "DNS return path was blocked"
        send("client0", "wlan0", ipv4_packet("10.42.0.20", "10.42.0.1", 40101, 1883))
        assert observe(backend, "10.42.0.20", "172.28.20.2", 40101, 1883), "Published allowed service was blocked"
        send("backend0", "bridge0", ipv4_packet("172.28.20.2", "10.42.0.20", 1883, 40101))
        assert observe(client, "10.42.0.1", "10.42.0.20", 1883, 40101), "Service return path was blocked"
        for index, (destination, port) in enumerate((("10.42.0.1", 8123),
                                                    ("172.28.20.2", 53),
                                                    ("1.1.1.1", 53),
                                                    ("10.10.10.10", 1883))):
            sport = 40200 + index
            before = forwarding_drops()
            send("client0", "wlan0", ipv4_packet("10.42.0.20", destination, sport, port))
            forwarded_destination = "172.28.20.2" if destination == "10.42.0.1" else destination
            assert not observe(backend, "10.42.0.20", forwarded_destination, sport, port), f"Unexpected routed access to {destination}:{port}"
            assert forwarding_drops() == before + 1, f"Firewall did not account for dropping {destination}:{port}"
    print("PASS: Docker-style DNS/service DNAT and replies; denied unlisted service, direct backend and internet routing")
    check_dhcp_service(config)
    run("nft", "delete", "table", "ip", "docker_like")
    run("nft", "delete", "table", "inet", "isolated_wifi_ap")
