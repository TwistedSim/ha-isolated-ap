from dataclasses import replace
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

APP = Path(__file__).resolve().parents[1] / "isolated_ap" / "app"
sys.path.insert(0, str(APP))
from configuration import Config, ConfigError


def options():
    return {
        "ssid": "Private-IoT", "password": "correct horse battery staple",
        "country": "US", "channel": 6, "interface": "wlan0",
        "gateway": "10.42.0.1/24", "dhcp_start": "10.42.0.20",
        "dhcp_end": "10.42.0.100", "lease_hours": 12,
        "dns_servers": ["10.10.10.3"], "reservations": [],
        "client_isolation": True, "host_tcp_ports": [], "host_udp_ports": [],
        "trusted_networks": [],
    }


class ConfigurationTests(unittest.TestCase):
    def test_trusted_networks_validate_private_nonoverlapping_cidrs(self):
        for value in (["0.0.0.0/0"], ["10.42.0.0/24"], ["10.10.10.1/24"],
                      ["10.10.10.0/24\naccept"], ["::/0"]):
            self.reject("trusted_networks", value)
        raw = options()
        raw["trusted_networks"] = ["10.10.10.0/24", "10.20.20.0/24"]
        firewall = replace(Config.parse(raw), ingress_interface="eth0").firewall()
        self.assertIn('iifname "eth0" ip saddr { 10.10.10.0/24, 10.20.20.0/24 }', firewall)
        self.assertIn('oifname "eth0" ip daddr { 10.10.10.0/24, 10.20.20.0/24 } ct direction reply', firewall)
        self.reject("home_interface", "wlan0")

    def test_missing_options_are_rejected(self):
        for field in options():
            raw = options()
            del raw[field]
            with self.assertRaises(ConfigError, msg=f"missing {field} accepted"):
                Config.parse(raw)

    def test_trusted_firewall_requires_resolved_runtime_interface(self):
        raw = options()
        raw["trusted_networks"] = ["10.10.10.0/24"]
        with self.assertRaises(ConfigError):
            Config.parse(raw).firewall()
        self.reject("ingress_interface", "eth0")

    def reject(self, key, value):
        raw = options()
        raw[key] = value
        with self.assertRaises(ConfigError, msg=f"{key} accepted invalid input"):
            Config.parse(raw)

    def test_valid_default_shape(self):
        c = Config.parse(options())
        self.assertEqual(str(c.gateway.network), "10.42.0.0/24")

    def test_password_injection_and_lengths(self):
        for value in ("short", "a" * 64, "x" * 8 + "\nwpa=0", "héllo world", 123):
            self.reject("password", value)

    def test_ssid_byte_limit_and_control_characters(self):
        for value in ("", "é" * 17, "x\ninterface=eth0", "a\x00b", "a\x7fb"):
            self.reject("ssid", value)
        raw = options()
        raw["ssid"] = "é" * 16
        Config.parse(raw)

    def test_interface_and_country_cannot_inject_commands(self):
        for value in ("lo", "wlan0\n", "wlan0;reboot", "../eth0", "x" * 16):
            self.reject("interface", value)
        self.reject("country", "US\nwpa=0")

    def test_network_and_pool_validation(self):
        for value in ("10.42.0.1", "10.42.0.1/16", "8.8.8.1/24",
                      "10.42.0.0/24", "10.42.0.255/24", "::1/24"):
            self.reject("gateway", value)
        for field, value in (("dhcp_start", "10.42.0.1"),
                             ("dhcp_start", "10.42.0.101"),
                             ("dhcp_end", "10.42.0.255"),
                             ("dhcp_end", "10.43.0.22")):
            self.reject(field, value)

    def test_port_widget_values_are_validated_and_normalized(self):
        for field in ("host_tcp_ports", "host_udp_ports"):
            raw = options()
            raw[field] = ["1883", "8883", "1883", 8883]
            self.assertEqual(getattr(Config.parse(raw), field), (1883, 8883))
            for value in (1883, "1883", ["0"], ["65536"], ["53"], ["67"],
                          ["68"], ["-1"], ["1.5"], ["1883\n"], [" 1883"],
                          [True], [1883.0], [None], ["1883;accept"], ["１２"]):
                self.reject(field, value)

    def test_schema_types_are_not_coerced(self):
        self.reject("channel", True)
        self.reject("client_isolation", 1)
        self.reject("lease_hours", "12")
        self.reject("host_tcp_ports", [True])
        self.reject("host_udp_ports", [0])
        self.reject("host_tcp_ports", [65536])
        self.reject("host_udp_ports", [53])
        raw = options()
        raw["unknown"] = "ignored?"
        with self.assertRaises(ConfigError):
            Config.parse(raw)

    def test_reservation_validation(self):
        for reservations in (
            [{"mac": "ff:ff:ff:ff:ff:ff", "ip": "10.42.0.22"}],
            [{"mac": "00:00:00:00:00:00", "ip": "10.42.0.22"}],
            [{"mac": "02:00:00:00:00:01", "ip": "10.42.0.1"}],
            [{"mac": "02:00:00:00:00:01\n", "ip": "10.42.0.22"}],
            [{"mac": "02:00:00:00:00:01", "ip": "10.10.10.22"}],
            [{"mac": "02:00:00:00:00:01", "ip": "10.42.0.22"},
             {"mac": "02:00:00:00:00:01", "ip": "10.42.0.23"}],
            [{"mac": "02:00:00:00:00:01", "ip": "10.42.0.22"},
             {"mac": "02:00:00:00:00:02", "ip": "10.42.0.22"}],
        ):
            self.reject("reservations", reservations)

    def test_dns_rejects_local_ap_and_invalid_addresses(self):
        for value in (["127.0.0.1"], ["10.42.0.1"], ["224.0.0.1"],
                      ["::1"], ["10.10.10.2\nport=53"]):
            self.reject("dns_servers", value)

    def test_hostapd_escapes_ssid_and_uses_derived_key(self):
        raw = options()
        raw["ssid"] = " #IoT=é "
        c = Config.parse(raw)
        rendered = c.hostapd()
        self.assertNotIn(raw["password"], rendered)
        self.assertIn(f'ssid2={raw["ssid"].encode().hex()}\n', rendered)
        expected = hashlib.pbkdf2_hmac("sha1", raw["password"].encode(), raw["ssid"].encode(), 4096, 32).hex()
        self.assertIn(f"wpa_psk={expected}\n", rendered)
        self.assertIn("rsn_pairwise=CCMP\n", rendered)
        self.assertNotIn("ht_capab", rendered)

    def test_dhcp_has_no_dns_and_announces_external_resolver(self):
        c = Config.parse(options())
        text = c.dhcp("/data/dhcp/leases")
        self.assertEqual(text.splitlines().count("port=0"), 1)
        self.assertIn("dhcp-option=option:dns-server,10.10.10.3\n", text)
        self.assertNotIn("address=/", text)
        self.assertNotIn("server=", text)
        self.assertNotIn("enable-ra", text)

    def test_empty_dns_explicitly_suppresses_dns_option(self):
        raw = options()
        raw["dns_servers"] = []
        c = Config.parse(raw)
        self.assertIn("dhcp-option=option:dns-server\n", c.dhcp("/tmp/leases"))
        self.assertNotIn("dport 53", c.firewall())

    def test_firewall_has_ipv6_and_bidirectional_routing_drops(self):
        text = Config.parse(options()).firewall()
        self.assertEqual(text.count("meta nfproto ipv6 counter drop"), 4)
        self.assertNotIn("masquerade", text)
        self.assertNotIn("flush ruleset", text)
        self.assertNotIn("hook prerouting", text)
        for name in ("ap_input", "ap_forward_in", "ap_forward_out", "ap_output"):
            chain = text.split(f"chain {name} {{", 1)[1].split("}", 1)[0]
            # Don't split on an nft set's closing brace.
            self.assertIn("counter", chain)
        self.assertIn('iifname "wlan0" jump ap_forward_in', text)
        self.assertIn('oifname "wlan0" jump ap_forward_out', text)

    def test_docker_dns_allowlist_matches_original_destination(self):
        text = Config.parse(options()).firewall()
        for proto in ("tcp", "udp"):
            self.assertIn(f"meta l4proto {proto} ct original ip daddr {{ 10.10.10.3 }} ct original proto-dst 53", text)
        self.assertIn("ct status dnat ct direction original", text)
        self.assertIn("ct direction reply ct state established,related", text)

    def test_custom_services_only_exposed_at_ap_gateway(self):
        raw = options()
        raw["host_tcp_ports"] = [8883, 1883, 1883]
        text = Config.parse(raw).firewall()
        self.assertIn("ip daddr 10.42.0.1 tcp dport { 1883, 8883 }", text)
        self.assertIn("ct original ip daddr 10.42.0.1 ct original proto-dst { 1883, 8883 }", text)

    def test_dhcp_config_passes_real_dnsmasq_parser(self):
        import shutil
        if not shutil.which("dnsmasq"):
            self.skipTest("dnsmasq is unavailable")
        for dns in ([], ["10.10.10.3"]):
            raw = options()
            raw["dns_servers"] = dns
            raw["reservations"] = [{"mac": "02:00:00:00:00:01", "ip": "10.42.0.5"}]
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "dhcp.conf"
                path.write_text(Config.parse(raw).dhcp(f"{folder}/leases"))
                result = subprocess.run(["dnsmasq", "--test", f"--conf-file={path}"],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
