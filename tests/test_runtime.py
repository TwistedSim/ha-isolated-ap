import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "isolated_ap" / "app"))
from configuration import Config, ConfigError, OWNER, TABLE
from main import Runtime
from test_configuration import options
import home_routing


class FakeRuntime(Runtime):
    def __init__(self, folder):
        super().__init__(Config.parse(options()), Path(folder), Path(folder) / "run")
        self.commands = []
        self.table_present = True
        self.fail_down = False

    def command(self, *args, check=True):
        self.commands.append(args)
        if args[:5] == ("ip", "link", "set", "dev", "wlan0") and args[-1] == "down" and self.fail_down:
            raise RuntimeError("could not disable Wi-Fi")
        return subprocess.CompletedProcess(args, 0, "", "")

    def json_command(self, *args):
        self.commands.append(args)
        if args == ("ip", "-j", "-4", "route", "show", "default"):
            return [{"dev": "eth0"}]
        if "address" in args:
            return [{"addr_info": [{"local": "10.42.0.1", "prefixlen": 24},
                                   {"local": "10.42.0.2", "prefixlen": 24}]}]
        raise AssertionError(args)

    def own_table_exists(self):
        return self.table_present


class RecoveryTests(unittest.TestCase):
    def test_auto_resolves_vpn_container_32_to_bridge_without_nm(self):
        raw = options()
        raw["trusted_networks"] = ["172.28.10.7/32"]
        runtime = Runtime(Config.parse(raw))
        with patch.object(runtime, "json_command", side_effect=[
            [{"dev": "hassio"}],
            [{"flags": ["UP"], "linkinfo": {"info_kind": "bridge"}}],
        ]) as command, patch.object(runtime, "command") as nm:
            runtime.resolve_ingress_interface()
            self.assertEqual(runtime.config.ingress_interface, "hassio")
            self.assertEqual(command.call_args_list[0].args[-1], "172.28.10.7")
            nm.assert_not_called()

    def test_mixed_ingress_paths_are_rejected(self):
        raw = options()
        raw["trusted_networks"] = ["10.10.10.0/24", "172.28.10.7/32"]
        runtime = Runtime(Config.parse(raw))
        with patch.object(runtime, "json_command", side_effect=[[{"dev": "eth0"}], [{"dev": "hassio"}]]):
            with self.assertRaises(ConfigError):
                runtime.resolve_ingress_interface()

    def test_host_wireguard_interface_is_supported(self):
        raw = options()
        raw["trusted_networks"] = ["10.20.20.0/24"]
        runtime = Runtime(Config.parse(raw))
        with patch.object(runtime, "json_command", side_effect=[
            [{"dev": "wg0"}], [{"flags": ["UP"], "linkinfo": {"info_kind": "wireguard"}}],
        ]):
            runtime.resolve_ingress_interface()
        self.assertEqual(runtime.config.ingress_interface, "wg0")

    def test_foreign_routing_chain_is_never_removed(self):
        calls = []
        def command(*args, **kwargs):
            calls.append(args)
            return subprocess.CompletedProcess(args, 0,
                "-P FORWARD DROP\n-N ISOLATED_AP_HOME\n-A ISOLATED_AP_HOME -j ACCEPT\n", "")
        with self.assertRaises(ConfigError):
            home_routing.remove(command)
        self.assertEqual(len(calls), 1)

    def test_unsupported_drop_firewall_is_rejected(self):
        raw = options()
        raw["trusted_networks"] = ["10.10.10.0/24"]
        def command(*args, **kwargs):
            return subprocess.CompletedProcess(args, 0, "-P FORWARD DROP\n", "")
        with self.assertRaises(ConfigError):
            home_routing.install(Config.parse(raw), command)

    def new_runtime(self, folder):
        runtime = FakeRuntime(folder)
        runtime.save_state({"version": 1, "interface": "wlan0", "gateway": "10.42.0.1/24",
                            "managed": True, "up": False})
        return runtime

    def test_cleanup_disables_interface_before_removing_firewall(self):
        with tempfile.TemporaryDirectory() as folder:
            r = self.new_runtime(folder)
            r.restore()
            down = r.commands.index(("ip", "link", "set", "dev", "wlan0", "down"))
            firewall = r.commands.index(("nft", "delete", "table", "inet", TABLE))
            self.assertLess(down, firewall)
            self.assertIn(("ip", "address", "del", "10.42.0.1/24", "dev", "wlan0"), r.commands)
            self.assertFalse(any("flush" in c for c in r.commands))
            self.assertFalse(r.state_path.exists())
            self.assertIn(("nmcli", "device", "set", "wlan0", "managed", "yes"), r.commands)

    def test_failed_interface_shutdown_keeps_firewall_and_journal(self):
        with tempfile.TemporaryDirectory() as folder:
            r = self.new_runtime(folder)
            r.fail_down = True
            with self.assertRaises(RuntimeError):
                r.restore()
            self.assertTrue(r.state_path.exists())
            self.assertFalse(any(c[0] == "nft" and "delete" in c for c in r.commands))

    def test_recovery_will_not_take_down_current_uplink(self):
        with tempfile.TemporaryDirectory() as folder:
            r = self.new_runtime(folder)
            with patch.object(r, "default_routes", return_value=[{"dev": "wlan0"}]):
                with self.assertRaises(ConfigError):
                    r.restore()
            self.assertTrue(r.state_path.exists())
            self.assertFalse(any("down" in c for c in r.commands))

    def test_missing_table_is_safe_to_recover(self):
        with tempfile.TemporaryDirectory() as folder:
            r = self.new_runtime(folder)
            r.table_present = False
            r.restore()
            self.assertIsNone(r.state)

    def test_journal_contains_no_credentials(self):
        with tempfile.TemporaryDirectory() as folder:
            r = self.new_runtime(folder)
            data = r.state_path.read_text()
            self.assertNotIn("password", data)
            self.assertNotIn(options()["password"], data)
            self.assertEqual(r.state_path.stat().st_mode & 0o777, 0o600)

    def test_firewall_name_collision_is_not_deleted(self):
        with tempfile.TemporaryDirectory() as folder:
            r = Runtime(Config.parse(options()), Path(folder))
            with patch.object(r, "json_command", side_effect=[
                {"nftables": [{"table": {"family": "inet", "name": TABLE}}]},
                {"nftables": [{"table": {"family": "inet", "name": TABLE, "comment": "another-owner"}}]},
            ]):
                with self.assertRaises(ConfigError):
                    r.own_table_exists()

    def test_permission_error_is_not_treated_as_missing_firewall(self):
        with tempfile.TemporaryDirectory() as folder:
            r = Runtime(Config.parse(options()), Path(folder))
            with patch.object(r, "json_command", side_effect=RuntimeError("permission denied")):
                with self.assertRaises(RuntimeError):
                    r.own_table_exists()


if __name__ == "__main__":
    unittest.main()
