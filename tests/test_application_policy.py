"""Verify the ix Home Assistant service and its scoped LAN exposure."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


class HomeAssistantPolicyTests(unittest.TestCase):
    def test_home_assistant_is_minimal_with_explicit_roborock_dependencies(self):
        text = (ROOT / "services.nix").read_text()
        self.assertIn('server_host = "127.0.0.1";', text)
        components = re.search(r"extraComponents\s*=\s*\[([^]]*)\]", text)
        self.assertIsNotNone(components)
        self.assertEqual(re.findall(r'"([^"]+)"', components.group(1)), [
            "met", "roborock", "google_translate", "cast", "apple_tv",
            "androidtv_remote", "ssdp", "sonos",
        ])
        self.assertNotRegex(text, r"(?m)^\s*default_config\s*=")
        self.assertNotRegex(text, r"(?m)^\s*roborock\s*=")
        self.assertNotIn("ConditionPathExists", text)
        self.assertNotIn("raspi4-ha-check", text)
        self.assertNotIn("firewall.interfaces.tailscale0.allowedTCPPorts", text)

    def test_home_assistant_pins_matter_time_sync(self):
        text = (ROOT / "services.nix").read_text()
        self.assertIn("pkgs.buildHomeAssistantComponent", text)
        self.assertIn('domain = "matter_time_sync";', text)
        self.assertIn('version = "2.2.2";', text)
        self.assertIn('rev = "e74b7d7c339c476a87eb2778c613f93a22f9f54b";', text)
        self.assertIn('hash = "sha256-e5XxmIE/QWDJK9cVZZ3aFksXzLf+PxPIAbODhcy7RAw=";', text)
        self.assertIn("pkgs.home-assistant.python3Packages.aiohttp", text)
        self.assertNotRegex(text, r'allowedTCPPorts\s*=\s*\[[^]]*\b5580\b')

    def test_home_assistant_records_all_appliance_and_alpstuga_measurements(self):
        text = (ROOT / "services.nix").read_text()
        self.assertIn("energy = { };", text)
        self.assertIn("history = { };", text)
        recorder = re.search(r'recorder\s*=\s*\{\s*include.entities\s*=\s*\[([^]]*)\]', text)
        self.assertIsNotNone(recorder)
        self.assertEqual(re.findall(r'"([^"]+)"', recorder.group(1)), [
            "sensor.kitchen_grillplats_plug_fridge_energy",
            "sensor.kitchen_grillplats_plug_fridge_power",
            "sensor.grillplats_plug_energy",
            "sensor.grillplats_plug_power",
            "sensor.grillplats_plug_energy_2",
            "sensor.grillplats_plug_power_2",
            "sensor.alpstuga_air_quality_monitor_temperature",
            "sensor.alpstuga_air_quality_monitor_humidity",
            "sensor.alpstuga_air_quality_monitor_carbon_dioxide",
            "sensor.alpstuga_air_quality_monitor_pm2_5",
            "sensor.alpstuga_air_quality_monitor_air_quality",
        ])
        # Avoid phone health/energy-class calorie data and device diagnostics.
        self.assertNotIn("moto_g_power", recorder.group(1))
        self.assertNotIn("thread_", recorder.group(1))
        self.assertNotIn('"sensor.*power*"', text)
        self.assertNotIn("include.entity_globs", text)
        self.assertNotIn("include.domains", text)
        self.assertNotRegex(text, r"(?m)^\s*default_config\s*=")

    def test_home_assistant_explicitly_enables_companion_app(self):
        text = (ROOT / "services.nix").read_text()
        config = text.split('    config = {', 1)[1]
        self.assertIn('mobile_app = { };', config)
        self.assertNotRegex(config, r'(?m)^\s*default_config\s*=')
        self.assertIn('server_host = "127.0.0.1";', config)

    def test_home_assistant_lan_proxy_preserves_private_backend(self):
        text = (ROOT / "services.nix").read_text()
        self.assertIn('systemd.sockets.home-assistant-lan = {', text)
        self.assertIn('wantedBy = [ "sockets.target" ];', text)
        self.assertIn('listenStreams = [ "0.0.0.0:8124" ];', text)
        self.assertIn('socketConfig.BindToDevice = "end0";', text)
        self.assertIn('requires = [ "home-assistant.service" ];', text)
        self.assertIn('systemd-socket-proxyd 127.0.0.1:8123";', text)
        self.assertIn('DynamicUser = true;', text)
        self.assertIn('ProtectSystem = "strict";', text)
        self.assertRegex(text, r'RestrictAddressFamilies = \[\s*"AF_INET"\s*"AF_UNIX"\s*\];')
        self.assertIn('server_host = "127.0.0.1";', text)
        self.assertNotRegex(text, r"(?m)^\s*(trusted_networks|trusted_proxies|use_x_forwarded_for)\s*=")
        self.assertNotIn('[::]', text)

    def test_home_assistant_lan_firewall_is_ipv4_subnet_scoped(self):
        text = (ROOT / "services.nix").read_text()
        rule = re.search(r'homeAssistantLanRule = "([^"]+)";', text)
        self.assertIsNotNone(rule)
        self.assertEqual(
            rule.group(1),
            '-i end0 -s 192.168.1.0/24 -d 192.168.1.0/24 -p tcp --dport 8124 '
            '-m comment --comment ix-home-assistant-lan -j nixos-fw-accept',
        )
        self.assertIn('iptables -w -A nixos-fw ${homeAssistantLanRule}', text)
        self.assertIn('iptables -w -D nixos-fw ${homeAssistantLanRule} 2>/dev/null || true', text)
        self.assertNotRegex(text, r'allowedTCPPorts\s*=\s*\[[^]]*\b812[34]\b')
        self.assertNotRegex(text, r'trustedInterfaces\s*=\s*\[[^]]*"end0"')

    def test_sonos_callback_is_only_ipv4_home_lan(self):
        text = (ROOT / "services.nix").read_text()
        rule = re.search(r'sonosEventRule = "([^"]+)";', text)
        self.assertIsNotNone(rule)
        self.assertEqual(rule.group(1), '-i end0 -s 192.168.1.0/24 -d 192.168.1.0/24 -p tcp --dport 1400 -m comment --comment ix-sonos-events-lan -j nixos-fw-accept')
        self.assertIn('iptables -w -A nixos-fw ${sonosEventRule}', text)
        self.assertIn('iptables -w -D nixos-fw ${sonosEventRule} 2>/dev/null || true', text)
        self.assertNotRegex(text, r'allowedTCPPorts\s*=\s*\[[^]]*\b1400\b')
