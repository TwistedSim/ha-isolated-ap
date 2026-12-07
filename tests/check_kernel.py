"""Run only in a disposable container with --network none --cap-add NET_ADMIN."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_configuration import Config, options
from packet_checks import check_packets
from home_access_checks import check_home_access, check_vpn_access


def run(*args):
    return subprocess.run(args, check=True, text=True, capture_output=True)


def main():
    # Refuse host-like networking; this test must not install rules on a real LAN.
    links = json.loads(run("ip", "-j", "link", "show").stdout)
    if any(link["ifname"] != "lo" for link in links):
        raise SystemExit("Refusing kernel check: expected a --network none container")
    source = Path(__file__).resolve().parents[1] / "isolated_ap" / "app"
    for name in ("main.py", "configuration.py", "home_routing.py"):
        assert (source / name).read_bytes() == (Path("/opt/isolated-ap") / name).read_bytes(), \
            f"Packaged {name} differs from tested source; rebuild the production image"
    cases = []
    base = options()
    cases.append(base)
    no_dns = options()
    no_dns["dns_servers"] = []
    cases.append(no_dns)
    services = options()
    services["host_tcp_ports"] = [1883, 8883]
    services["host_udp_ports"] = [123]
    services["dns_servers"].append("10.10.10.4")
    cases.append(services)
    with tempfile.TemporaryDirectory() as folder:
        for i, raw in enumerate(cases):
            config = Config.parse(raw)
            firewall = Path(folder) / "firewall.nft"
            firewall.write_text(config.firewall())
            run("nft", "--check", "--file", str(firewall))
            run("nft", "--file", str(firewall))
            contents = json.loads(run("nft", "-j", "list", "table", "inet", "isolated_wifi_ap").stdout)
            assert any("rule" in obj for obj in contents["nftables"])
            run("nft", "delete", "table", "inet", "isolated_wifi_ap")
            dhcp = Path(folder) / "dhcp.conf"
            dhcp.write_text(config.dhcp(f"{folder}/leases"))
            run("dnsmasq", "--test", f"--conf-file={dhcp}")
            print(f"PASS: kernel installed firewall and dnsmasq parsed configuration, case {i + 1}")
        packet_options = options()
        packet_options["host_udp_ports"] = [1883]
        check_packets(Config.parse(packet_options), Path(folder))
        check_home_access(Path(folder))
        check_vpn_access(Path(folder))
    subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", str(Path(__file__).parent), "-v"], check=True)


if __name__ == "__main__":
    main()
