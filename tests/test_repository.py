"""Validate app-repository metadata and source hygiene."""

from pathlib import Path
import re
import unittest

import yaml

from test_configuration import Config

ROOT = Path(__file__).resolve().parents[1]


class RepositoryTests(unittest.TestCase):
    def test_repository_metadata_has_no_placeholder_account(self):
        metadata = yaml.safe_load((ROOT / "repository.yaml").read_text())
        self.assertIsInstance(metadata.get("name"), str)
        self.assertTrue(metadata["name"].strip())
        self.assertFalse(set(metadata) - {"name", "url", "maintainer"})
        if "url" in metadata:
            self.assertTrue(metadata["url"].startswith("https://"))
            self.assertNotIn("YOUR", metadata["url"])

    def test_manifest_schema_translations_and_runtime_agree(self):
        manifest = yaml.safe_load((ROOT / "isolated_ap/config.yaml").read_text())
        fields = set(Config.__dataclass_fields__) - {"ingress_interface"}
        self.assertEqual(set(manifest["options"]), fields)
        self.assertEqual(set(manifest["schema"]), fields)
        translations = yaml.safe_load((ROOT / "isolated_ap/translations/en.yaml").read_text())
        self.assertEqual(set(translations["configuration"]), fields)
        options = dict(manifest["options"], password="synthetic-test-password")
        Config.parse(options)
        self.assertEqual(manifest["options"]["password"], "")
        self.assertEqual(manifest["options"]["trusted_networks"], [])
        self.assertEqual(manifest["options"]["dns_servers"], [])
        self.assertEqual(manifest["boot"], "manual")
        self.assertEqual(manifest["stage"], "experimental")
        self.assertEqual(manifest["image"], "ghcr.io/twistedsim/ha-isolated-ap-{arch}")

    def test_version_matches_container_label(self):
        manifest = yaml.safe_load((ROOT / "isolated_ap/config.yaml").read_text())
        version = manifest["version"]
        self.assertRegex(version, r"^\d+\.\d+\.\d+$")
        self.assertIn(f'io.hass.version="{version}"', (ROOT / "isolated_ap/Dockerfile").read_text())

    def test_port_schema_uses_visual_editor_string_lists(self):
        manifest = yaml.safe_load((ROOT / "isolated_ap/config.yaml").read_text())
        for field in ("host_tcp_ports", "host_udp_ports"):
            self.assertEqual(manifest["schema"][field], ["match(^[0-9]{1,5}$)"])
            self.assertEqual(manifest["options"][field], [])

    def test_request_only_expected_host_permissions(self):
        manifest = yaml.safe_load((ROOT / "isolated_ap/config.yaml").read_text())
        self.assertEqual(set(manifest["privileged"]), {"NET_ADMIN", "NET_RAW"})
        self.assertTrue(manifest["host_network"])
        self.assertTrue(manifest["host_dbus"])
        for key in ("full_access", "host_pid", "docker_api", "hassio_api", "homeassistant_api"):
            self.assertFalse(manifest.get(key, False), key)

    def test_public_sources_exclude_local_credentials_and_archives(self):
        skipped = {".git", ".venv", "__pycache__"}
        for path in ROOT.rglob("*"):
            if not path.is_file() or skipped.intersection(path.relative_to(ROOT).parts):
                continue
            self.assertNotIn(path.name, {"options.json", "secrets.yaml", ".env"})
            self.assertFalse(path.name.endswith((".pem", ".key", ".pcap", ".pcapng", ".tar.gz", ".zip")), path.name)
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")
            self.assertNotRegex(text, r"/(?:home|Users)/[A-Za-z0-9_.-]+/")


if __name__ == "__main__":
    unittest.main()
