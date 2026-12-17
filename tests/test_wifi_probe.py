#!/usr/bin/env python3
"""Standard-library unit tests for wifi_probe (no pytest required).

Run:  python3 -m unittest discover -s tests -v
   or: python3 tests/test_wifi_probe.py
"""

import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import wifi_probe as wp  # noqa: E402


AIRODUMP_CSV = (
    "BSSID,First seen,Last seen,Channel,Speed,Cipher,Authentication,Power,"
    "RX Quality,TX Quality,Beacons,# Data,#/s,MB,ENC,CIPHER,AUTH,WEP,"
    "LAN IP,ID Length,SSID\n"
    "AA:BB:CC:DD:EE:01,2026-01-01 00:00:00,2026-01-01 00:00:10,6,54,"
    "CCMP PSK,PSK,-50,50,50,100,5,0,54e,WPA2,CCMP,PSK,,0.0.0.0,10,Corp-Guest\n"
    "AA:BB:CC:DD:EE:02,2026-01-01 00:00:00,2026-01-01 00:00:10,11,54,"
    "WEP,Open,-67,40,40,100,5,0,54e,WEP,WEP,Open,,0.0.0.0,15,Lab-Legacy-WEP\n"
    "AA:BB:CC:DD:EE:03,2026-01-01 00:00:00,2026-01-01 00:00:10,1,54,,,"
    "-74,40,40,100,5,0,54e,OPN,,,0.0.0.0,11,OpenHotspot\n"
    "AA:BB:CC:DD:EE:04,2026-01-01 00:00:00,2026-01-01 00:00:10,36,54,"
    "CCMP SAE,SAE,-60,60,60,100,5,0,54e,WPA3,CCMP,SAE,,0.0.0.0,11,WPA3-Secure\n"
    "BSSID,Station MAC,First seen,Last seen,Power,RX Quality,TX Quality,"
    "Beacons,# Data,#/s,MB,ID Length,SSID,Not associated\n"
    "AA:BB:CC:DD:EE:01,11:22:33:44:55:66,2026-01-01 00:00:00,"
    "2026-01-01 00:00:10,-45,60,60,0,10,0,54e,0,,client-station\n"
)

IW_DEV_OUTPUT = (
    "phy#0\n"
    "\tInterface wlan0\n"
    "\t\tifindex 3\n"
    "\t\twdev 0x1\n"
    "\t\taddr 00:11:22:33:44:55\n"
    "\t\ttype managed\n"
    "\ttxpower 20.00 dBm\n"
)

IWCONFIG_OUTPUT = (
    "wlan0     IEEE 802.11  ESSID:off/any\n"
    "          Mode:Managed  Access Point: Not-Associated   Tx-Power=20 dBm\n"
    "          Power Management:on\n"
    "eth0      unassociated  ESSID:off/any\n"
    "          Mode:Managed\n"
)

WASH_OUTPUT = (
    "BSSID               Channel  RSSI  WPS Version  WPS Locked   ESSID\n"
    "-----------------------------------------------------------------------\n"
    "AA:BB:CC:DD:EE:09   6        -55   1.0          No           TestNet\n"
    "AA:BB:CC:DD:EE:0A   11       -70   2.0          Yes          LockedNet\n"
)


class RunCliMixin:
    def run_quiet(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = wp.main(argv)
        return code, out.getvalue(), err.getvalue()


class ParsingTest(unittest.TestCase):
    def test_parse_airodump_csv_records(self):
        nets = wp.parse_airodump_csv(AIRODUMP_CSV)
        self.assertEqual(len(nets), 4)
        first = nets[0]
        self.assertEqual(first["bssid"], "AA:BB:CC:DD:EE:01")
        self.assertEqual(first["ssid"], "Corp-Guest")
        self.assertEqual(first["channel"], 6)
        self.assertEqual(first["signal"], -50)
        self.assertEqual(first["encryption"], "WPA2")
        self.assertEqual(first["cipher"], "CCMP")
        self.assertEqual(first["auth"], "PSK")
        self.assertTrue(first["privacy"])

    def test_parse_airodump_csv_skips_station_section(self):
        nets = wp.parse_airodump_csv(AIRODUMP_CSV)
        self.assertNotIn("client-station", [net["ssid"] for net in nets])
        self.assertTrue(all(wp.is_bssid(net["bssid"]) for net in nets))

    def test_parse_airodump_csv_security_types(self):
        nets = wp.parse_airodump_csv(AIRODUMP_CSV)
        self.assertEqual([net["security"] for net in nets],
                         ["WPA2", "WEP", "OPEN", "WPA3-SAE"])

    def test_parse_airodump_csv_empty_is_safe(self):
        self.assertEqual(wp.parse_airodump_csv(""), [])
        self.assertEqual(wp.parse_airodump_csv(None), [])
        self.assertEqual(wp.parse_airodump_csv("garbage\r\nnot csv"), [])

    def test_parse_airodump_csv_legacy_header(self):
        legacy = (
            "BSSID,PWR,Beacons,#IV,LAN IP,ID Length,SSID\n"
            "00:11:22:33:44:55,-60,10,0,0.0.0.0,7,LegacyNet\n"
        )
        nets = wp.parse_airodump_csv(legacy)
        self.assertEqual(len(nets), 1)
        self.assertEqual(nets[0]["ssid"], "LegacyNet")
        self.assertEqual(nets[0]["signal"], -60)

    def test_detect_security_type(self):
        cases = [
            ({"encryption": "WPA2", "cipher": "CCMP", "auth": "PSK", "privacy": True}, "WPA2"),
            ({"encryption": "WPA1 WPA2", "cipher": "CCMP", "auth": "PSK", "privacy": True}, "WPA2"),
            ({"encryption": "WPA1", "cipher": "TKIP", "auth": "PSK", "privacy": True}, "WPA"),
            ({"encryption": "WEP", "cipher": "WEP", "auth": "Open", "privacy": True}, "WEP"),
            ({"encryption": "OPN", "cipher": "", "auth": "", "privacy": False}, "OPEN"),
            ({"encryption": "", "cipher": "", "auth": "", "privacy": False}, "OPEN"),
            ({"encryption": "WPA3", "cipher": "CCMP", "auth": "SAE", "privacy": True}, "WPA3-SAE"),
            ({"encryption": "WPA2", "cipher": "CCMP", "auth": "OWE", "privacy": True}, "WPA3-SAE"),
            ({"encryption": "", "cipher": "", "auth": "", "privacy": True}, "UNKNOWN"),
        ]
        for fields, expected in cases:
            with self.subTest(fields=fields):
                self.assertEqual(wp.detect_security_type(fields), expected)

    def test_supports_offline_psk_crack(self):
        self.assertTrue(wp.supports_offline_psk_crack("WPA2"))
        self.assertTrue(wp.supports_offline_psk_crack("WPA"))
        self.assertTrue(wp.supports_offline_psk_crack("WEP"))
        self.assertFalse(wp.supports_offline_psk_crack("WPA3-SAE"))
        self.assertFalse(wp.supports_offline_psk_crack("OPEN"))
        self.assertFalse(wp.supports_offline_psk_crack("UNKNOWN"))

    def test_parse_iw_dev(self):
        devices = wp.parse_iw_dev(IW_DEV_OUTPUT)
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["name"], "wlan0")
        self.assertEqual(devices[0]["addr"], "00:11:22:33:44:55")
        self.assertEqual(devices[0]["type"], "managed")
        self.assertEqual(devices[0]["phy"], "0")

    def test_parse_iwconfig(self):
        devices = wp.parse_iwconfig(IWCONFIG_OUTPUT)
        names = [d["name"] for d in devices]
        self.assertEqual(names, ["wlan0", "eth0"])
        self.assertEqual(devices[0]["type"], "managed")
        self.assertEqual(devices[0]["details"].get("essid"), "off/any")

    def test_parse_nmcli_and_ip_link(self):
        nmcli = wp.parse_nmcli_output("eth0:ethernet:00:11:22:33:44:00\n"
                                      "wlan0:wifi:00:11:22:33:44:55\n")
        self.assertEqual(len(nmcli), 1)
        self.assertEqual(nmcli[0]["name"], "wlan0")
        self.assertEqual(nmcli[0]["source"], "nmcli")
        links = wp.parse_ip_link_output(
            "2: eth0: <BROADCAST> mtu 1500 link/ether 00:11:22:33:44:00 brd ff:ff\n"
            "3: wlan0: <BROADCAST,MULTICAST> mtu 1500 "
            "link/ether 00:11:22:33:44:55 brd ff:ff\n")
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["addr"], "00:11:22:33:44:55")

    def test_bssid_and_channel_validation(self):
        self.assertTrue(wp.is_bssid("AA:BB:CC:DD:EE:01"))
        self.assertTrue(wp.is_bssid("00:11:22:33:44:55"))
        self.assertFalse(wp.is_bssid("AA:BB:CC:DD:EE"))
        self.assertFalse(wp.is_bssid(""))
        self.assertTrue(wp.valid_channel(6))
        self.assertTrue(wp.valid_channel("36"))
        self.assertFalse(wp.valid_channel(0))
        self.assertFalse(wp.valid_channel("abc"))

    def test_parse_cracker_outputs(self):
        self.assertEqual(wp.parse_aircrack_output("KEY FOUND! [ secretpass ]"), "secretpass")
        self.assertIsNone(wp.parse_aircrack_output("no key found"))
        self.assertEqual(wp.parse_hashcat_output("aabbccddeeff0011:hashcatpass"), "hashcatpass")
        self.assertIsNone(wp.parse_hashcat_output("nothing"))
        self.assertEqual(wp.parse_reaver_pin("WPS PIN: '12345678'"), "12345678")
        self.assertIsNone(wp.parse_reaver_pin("no pin"))

    def test_parse_wash_output(self):
        targets = wp.parse_wash_output(WASH_OUTPUT)
        self.assertEqual(len(targets), 2)
        self.assertEqual(targets[0]["bssid"], "AA:BB:CC:DD:EE:09")
        self.assertEqual(targets[0]["channel"], 6)
        self.assertEqual(targets[0]["wps_version"], "1.0")
        self.assertEqual(targets[1]["essid"], "LockedNet")
        self.assertTrue(targets[1]["locked"])

    def test_capture_name_security_hint(self):
        self.assertEqual(wp.security_from_capture_name("/tmp/wpa3_sae.cap"), "WPA3-SAE")
        self.assertEqual(wp.security_from_capture_name("/tmp/wep-ivs.cap"), "WEP")
        self.assertEqual(wp.security_from_capture_name("/tmp/net_wpa2.pcapng"), "WPA2")
        self.assertEqual(wp.security_from_capture_name("/tmp/cap.pcapng"), "UNKNOWN")

    def test_tool_list_complete(self):
        for tool in ("iw", "iwconfig", "ip", "nmcli", "airodump-ng", "airmon-ng",
                     "aireplay-ng", "aircrack-ng", "hcxpcapngtool", "hashcat",
                     "wash", "reaver", "wifite"):
            self.assertIn(tool, wp.ALL_TOOLS)

    def test_color_can_be_disabled(self):
        self.assertEqual(wp.c("hello", "red", enable=False), "hello")
        self.assertIn("\033", wp.c("hello", "red", enable=True))

    def test_report_contains_notices(self):
        report = wp.build_report("test", networks=[])
        self.assertIn("AUTHORIZED USE ONLY", report["authorized_use_only"])
        self.assertIn("T1557.004", report["attack_and_detection"])
        self.assertIn("T1110", report["attack_and_detection"])
        self.assertIn("deauthentication", report["attack_and_detection"])
        self.assertEqual(report["version"], wp.VERSION)


class RunCommandTest(unittest.TestCase):
    def test_missing_tool_returns_clean_error(self):
        result = wp.run_command(["definitely-not-a-real-tool-xyz"], timeout=1)
        self.assertFalse(result["ok"])
        self.assertIsNotNone(result["error"])
        self.assertNotIn("Traceback", str(result))

    def test_oserror_returns_clean_error(self):
        with mock.patch.object(wp.subprocess, "run", side_effect=OSError("boom")):
            result = wp.run_command(["iw", "dev"], timeout=1)
        self.assertFalse(result["ok"])
        self.assertIn("OSError", result["error"])

    def test_timeout_returns_clean_error(self):
        error = subprocess.TimeoutExpired(cmd=["iw"], timeout=1, output=b"partial")
        with mock.patch.object(wp.subprocess, "run", side_effect=error):
            result = wp.run_command(["iw", "dev"], timeout=1)
        self.assertFalse(result["ok"])
        self.assertTrue(result["error"].startswith("timed out"))
        self.assertIn("partial", result["out"])

    def test_success_result(self):
        completed = subprocess.CompletedProcess(args=["iw"], returncode=0,
                                                stdout="ok", stderr="")
        with mock.patch.object(wp.subprocess, "run", return_value=completed):
            result = wp.run_command(["iw"], timeout=1)
        self.assertTrue(result["ok"])
        self.assertEqual(result["out"], "ok")


class SelfTestAndDemoTest(RunCliMixin, unittest.TestCase):
    def test_self_test_entry_point(self):
        code, out, _err = self.run_quiet(["--self-test"])
        self.assertEqual(code, wp.EXIT_CLEAN)
        self.assertIn("internal checks passed", out)

    def test_demo_is_offline_and_finds_credentials(self):
        code, out, _err = self.run_quiet(["--demo", "--no-color"])
        self.assertEqual(code, wp.EXIT_FINDINGS)
        self.assertIn("OFFLINE DEMO", out)
        self.assertIn("Corp-Guest", out)
        self.assertIn("WPA3-SAE", out)
        self.assertIn("KEY FOUND: wpa2demo123", out)
        self.assertIn("T1557.004", out)
        self.assertIn("AUTHORIZED USE ONLY", out)
        self.assertNotIn("Traceback", out)

    def test_demo_does_not_need_tools(self):
        with mock.patch.object(wp.shutil, "which", return_value=None):
            code, out, _err = self.run_quiet(["--demo", "--no-color"])
        self.assertEqual(code, wp.EXIT_FINDINGS)
        self.assertIn("OFFLINE DEMO", out)

    def test_demo_writes_json_and_markdown(self):
        with tempfile.TemporaryDirectory() as directory:
            json_path = os.path.join(directory, "nested", "report.json")
            md_path = os.path.join(directory, "report.md")
            code, _out, _err = self.run_quiet(
                ["--demo", "--no-color", "--json", json_path, "--md", md_path])
            self.assertEqual(code, wp.EXIT_FINDINGS)
            with open(json_path, encoding="utf-8") as handle:
                import json
                report = json.load(handle)
            self.assertEqual(report["tool"], "wifi-probe")
            self.assertTrue(report["simulated"])
            self.assertEqual(len(report["networks"]), 5)
            with open(md_path, encoding="utf-8") as handle:
                markdown = handle.read()
            self.assertIn("# wifi-probe", markdown)
            self.assertIn("Corp-Guest", markdown)
            self.assertIn("T1557.004", markdown)

    def test_version_and_help(self):
        code, out, _err = self.run_quiet(["--version"])
        self.assertEqual(code, wp.EXIT_CLEAN)
        self.assertIn(wp.VERSION, out)
        code, out, _err = self.run_quiet(["--help"])
        self.assertEqual(code, wp.EXIT_CLEAN)
        self.assertIn("authorized", out.lower())
        self.assertIn("T1557.004", out)

    def test_write_markdown_direct(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "r.md")
            wp.write_markdown(wp.build_report("test", networks=wp.DEMO_NETWORKS), path)
            with open(path, encoding="utf-8") as handle:
                self.assertIn("WPA3-Secure", handle.read())


class CliErrorTest(RunCliMixin, unittest.TestCase):
    def assertCleanError(self, argv, expected):
        code, out, err = self.run_quiet(argv)
        self.assertEqual(code, wp.EXIT_ERROR, (argv, out, err))
        self.assertIn("error:", err)
        self.assertIn(expected, err)
        self.assertNotIn("Traceback", err)
        self.assertNotIn("Traceback", out)

    def test_no_arguments(self):
        self.assertCleanError([], "supply a primary mode")

    def test_mutually_exclusive_modes(self):
        self.assertCleanError(["--demo", "--self-test"], "mutually exclusive")

    def test_capture_requires_companions(self):
        self.assertCleanError(["--capture"], "--interface")
        self.assertCleanError(["--capture", "--interface", "wlan0"], "--bssid")
        self.assertCleanError(
            ["--capture", "--interface", "wlan0", "--bssid", "AA:BB:CC:DD:EE:01"],
            "--channel")
        self.assertCleanError(
            ["--capture", "--interface", "wlan0", "--bssid", "AA:BB:CC:DD:EE:01",
             "--channel", "6"], "--output")

    def test_capture_bad_bssid_and_channel(self):
        self.assertCleanError(
            ["--capture", "--interface", "wlan0", "--bssid", "not-a-mac",
             "--channel", "6", "--output", "/tmp/x"], "--bssid")
        self.assertCleanError(
            ["--capture", "--interface", "wlan0", "--bssid", "AA:BB:CC:DD:EE:01",
             "--channel", "9999", "--output", "/tmp/x"], "--channel")

    def test_crack_requires_capture_and_wordlist(self):
        self.assertCleanError(["--crack"], "--capture FILE")
        self.assertCleanError(["--crack", "--capture", "cap.cap"], "--wordlist")
        self.assertCleanError(
            ["--crack", "--capture", "cap.cap", "--wordlist", "words.txt"],
            "capture file not found")

    def test_crack_bad_tool_choice(self):
        self.assertCleanError(["--crack", "--tool", "john"], "invalid choice")

    def test_wps_and_admin_check_require_arguments(self):
        self.assertCleanError(["--wps"], "--interface")
        self.assertCleanError(["--admin-check"], "--target")
        self.assertCleanError(["--wps", "--interface", "wlan0", "--bssid", "bad",
                               "--active"], "--active requires")

    def test_unknown_option_is_clean(self):
        self.assertCleanError(["--no-such-option"], "error:")


class MissingToolTest(RunCliMixin, unittest.TestCase):
    """Every hardware/tool-backed mode degrades gracefully with no traceback."""

    def run_without_tools(self, argv):
        with mock.patch.object(wp.shutil, "which", return_value=None):
            return self.run_quiet(argv)

    def test_interfaces_without_tools(self):
        code, out, err = self.run_without_tools(["--interfaces", "--no-color"])
        self.assertEqual(code, wp.EXIT_ERROR)
        self.assertIn("error:", err)
        self.assertNotIn("Traceback", err + out)

    def test_scan_without_tools(self):
        code, out, err = self.run_without_tools(["--scan", "wlan0", "--no-color"])
        self.assertEqual(code, wp.EXIT_ERROR)
        self.assertIn("airodump-ng", err)
        self.assertNotIn("Traceback", err + out)

    def test_capture_without_tools(self):
        with tempfile.TemporaryDirectory() as directory:
            code, out, err = self.run_without_tools([
                "--capture", "--interface", "wlan0", "--bssid", "AA:BB:CC:DD:EE:01",
                "--channel", "6", "--output", directory, "--no-color"])
        self.assertEqual(code, wp.EXIT_ERROR)
        self.assertIn("not found", err)
        self.assertNotIn("Traceback", err + out)

    def test_capture_active_without_aircrack_suite(self):
        with tempfile.TemporaryDirectory() as directory:
            code, out, err = self.run_without_tools([
                "--capture", "--interface", "wlan0", "--bssid", "AA:BB:CC:DD:EE:01",
                "--channel", "6", "--output", directory, "--active", "--no-color"])
        self.assertEqual(code, wp.EXIT_ERROR)
        self.assertIn("not found", err)
        self.assertNotIn("Traceback", err + out)

    def test_crack_without_tools(self):
        with tempfile.TemporaryDirectory() as directory:
            capture = os.path.join(directory, "capture.cap")
            words = os.path.join(directory, "words.txt")
            with open(capture, "wb") as handle:
                handle.write(b"\xd4\xc3\xb2\xa1")
            with open(words, "w", encoding="utf-8") as handle:
                handle.write("password\n")
            code, out, err = self.run_without_tools([
                "--crack", "--capture", capture, "--wordlist", words, "--no-color"])
        self.assertEqual(code, wp.EXIT_ERROR)
        self.assertIn("not found", err)
        self.assertNotIn("Traceback", err + out)

    def test_wps_without_tools(self):
        code, out, err = self.run_without_tools(["--wps", "--interface", "wlan0", "--no-color"])
        self.assertEqual(code, wp.EXIT_ERROR)
        self.assertIn("wash", err)
        self.assertNotIn("Traceback", err + out)

    def test_which_that_raises_is_clean(self):
        with mock.patch.object(wp.shutil, "which", side_effect=OSError("permissions")):
            code, out, err = self.run_quiet(["--scan", "wlan0", "--no-color"])
        self.assertEqual(code, wp.EXIT_ERROR)
        self.assertNotIn("Traceback", err + out)


class ModeIntegrationTest(RunCliMixin, unittest.TestCase):
    def fake_runner(self, commands):
        def runner(argv, timeout=60, cwd=None):
            commands.append(list(argv))
            if argv[0] == "airodump-ng" and "--write" in argv:
                prefix = argv[argv.index("--write") + 1]
                if "--output-format" in argv and argv[argv.index("--output-format") + 1] == "csv":
                    with open(prefix + ".csv", "w", encoding="utf-8") as handle:
                        handle.write(AIRODUMP_CSV)
                else:
                    with open(prefix + ".pcapng", "wb") as handle:
                        handle.write(b"\x0a\x0d\x0d\x0a")
                return {"ok": True, "code": None, "out": "", "err": "",
                        "error": "timed out after 30s"}
            if argv[0] == "airodump-ng":
                return {"ok": True, "code": None, "out": "", "err": "",
                        "error": "timed out after 30s"}
            if argv[0] == "aireplay-ng":
                return {"ok": True, "code": 0, "out": "Sent 5 deauth frames",
                        "err": "", "error": None}
            if argv[0] == "aircrack-ng":
                return {"ok": True, "code": 0,
                        "out": "KEY FOUND! [ recoveredpass ]", "err": "", "error": None}
            if argv[0] == "hcxpcapngtool":
                hash_file = argv[argv.index("-o") + 1]
                with open(hash_file, "w", encoding="utf-8") as handle:
                    handle.write("WPA*02*hash\n")
                return {"ok": True, "code": 0, "out": "", "err": "", "error": None}
            if argv[0] == "hashcat":
                return {"ok": True, "code": 0,
                        "out": "aabbccddeeff0011:hashcatpass", "err": "", "error": None}
            if argv[0] == "wash":
                return {"ok": True, "code": None, "out": WASH_OUTPUT,
                        "err": "", "error": "timed out after 20s"}
            if argv[0] == "reaver":
                return {"ok": True, "code": 0, "out": "WPS PIN: '87654321'",
                        "err": "", "error": None}
            return {"ok": True, "code": 0, "out": "", "err": "", "error": None}
        return runner

    def test_scan_integration(self):
        commands = []
        with mock.patch.object(wp.shutil, "which", return_value="/usr/bin/tool"), \
             mock.patch.object(wp, "run_command", side_effect=self.fake_runner(commands)):
            code, out, err = self.run_quiet(["--scan", "wlan0", "--no-color"])
        self.assertEqual(code, wp.EXIT_CLEAN, err)
        self.assertIn("4 network(s) discovered", out)
        self.assertIn("Corp-Guest", out)
        self.assertIn("WPA3-SAE", out)
        self.assertIn("T1557.004", out)
        self.assertTrue(any(cmd[0] == "airodump-ng" for cmd in commands))
        self.assertFalse(any(cmd[0] in ("aireplay-ng", "reaver") for cmd in commands))

    def test_capture_is_passive_without_active(self):
        commands = []
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(wp.shutil, "which", return_value="/usr/bin/tool"), \
                 mock.patch.object(wp, "run_command", side_effect=self.fake_runner(commands)):
                code, out, err = self.run_quiet([
                    "--capture", "--interface", "wlan0", "--bssid", "AA:BB:CC:DD:EE:01",
                    "--channel", "6", "--output", directory, "--no-color"])
                written = os.listdir(directory)
            self.assertEqual(code, wp.EXIT_CLEAN, err)
            self.assertTrue(any(cmd[0] == "airodump-ng" for cmd in commands))
            self.assertFalse(any(cmd[0] == "aireplay-ng" for cmd in commands))
            self.assertEqual(written, ["capture_aabbccddee01_ch6.pcapng"])
            self.assertIn("capture file(s)", out)

    def test_capture_active_sends_deauth(self):
        commands = []
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(wp.shutil, "which", return_value="/usr/bin/tool"), \
                 mock.patch.object(wp, "run_command", side_effect=self.fake_runner(commands)):
                code, out, err = self.run_quiet([
                    "--capture", "--interface", "wlan0", "--bssid", "AA:BB:CC:DD:EE:01",
                    "--channel", "6", "--output", directory, "--active", "--no-color"])
            self.assertEqual(code, wp.EXIT_CLEAN, err)
        self.assertTrue(any(cmd[0] == "aireplay-ng" and "--deauth" in cmd
                            for cmd in commands))
        self.assertIn("--active", out)

    def test_crack_aircrack_recovers_password(self):
        commands = []
        with tempfile.TemporaryDirectory() as directory:
            capture = os.path.join(directory, "cap_wpa2.pcapng")
            words = os.path.join(directory, "words.txt")
            with open(capture, "wb") as handle:
                handle.write(b"\xd4\xc3\xb2\xa1")
            with open(words, "w", encoding="utf-8") as handle:
                handle.write("recoveredpass\n")
            with mock.patch.object(wp.shutil, "which", return_value="/usr/bin/tool"), \
                 mock.patch.object(wp, "run_command", side_effect=self.fake_runner(commands)):
                code, out, err = self.run_quiet([
                    "--crack", "--capture", capture, "--wordlist", words, "--no-color"])
            self.assertEqual(code, wp.EXIT_FINDINGS, err)
        self.assertIn("KEY FOUND: recoveredpass", out)
        self.assertTrue(any(cmd[0] == "aircrack-ng" for cmd in commands))

    def test_crack_hashcat_path(self):
        commands = []
        with tempfile.TemporaryDirectory() as directory:
            capture = os.path.join(directory, "cap.pcapng")
            words = os.path.join(directory, "words.txt")
            with open(capture, "wb") as handle:
                handle.write(b"\xd4\xc3\xb2\xa1")
            with open(words, "w", encoding="utf-8") as handle:
                handle.write("hashcatpass\n")
            with mock.patch.object(wp.shutil, "which", return_value="/usr/bin/tool"), \
                 mock.patch.object(wp, "run_command", side_effect=self.fake_runner(commands)):
                code, out, err = self.run_quiet([
                    "--crack", "--capture", capture, "--wordlist", words,
                    "--tool", "hashcat", "--no-color"])
            self.assertEqual(code, wp.EXIT_FINDINGS, err)
        self.assertTrue(any(cmd[0] == "hcxpcapngtool" for cmd in commands))
        self.assertTrue(any(cmd[0] == "hashcat" and "--potfile-disable" in cmd
                            for cmd in commands))
        self.assertIn("KEY FOUND: hashcatpass", out)

    def test_crack_wpa3_claims_no_crack(self):
        with tempfile.TemporaryDirectory() as directory:
            capture = os.path.join(directory, "wpa3_sae.cap")
            words = os.path.join(directory, "words.txt")
            with open(capture, "wb") as handle:
                handle.write(b"\xd4\xc3\xb2\xa1")
            with open(words, "w", encoding="utf-8") as handle:
                handle.write("password\n")
            with mock.patch.object(wp.shutil, "which", return_value=None):
                code, out, err = self.run_quiet([
                    "--crack", "--capture", capture, "--wordlist", words, "--no-color"])
        self.assertEqual(code, wp.EXIT_CLEAN, err)
        self.assertIn("does not apply", out)
        self.assertNotIn("KEY FOUND:", out)

    def test_wps_passive_and_active(self):
        commands = []
        with mock.patch.object(wp.shutil, "which", return_value="/usr/bin/tool"), \
             mock.patch.object(wp, "run_command", side_effect=self.fake_runner(commands)):
            code, out, err = self.run_quiet(["--wps", "--interface", "wlan0", "--no-color"])
        self.assertEqual(code, wp.EXIT_CLEAN, err)
        self.assertIn("TestNet", out)
        self.assertFalse(any(cmd[0] == "reaver" for cmd in commands))

        commands = []
        with mock.patch.object(wp.shutil, "which", return_value="/usr/bin/tool"), \
             mock.patch.object(wp, "run_command", side_effect=self.fake_runner(commands)):
            code, out, err = self.run_quiet([
                "--wps", "--interface", "wlan0", "--bssid", "AA:BB:CC:DD:EE:09",
                "--active", "--no-color"])
        self.assertEqual(code, wp.EXIT_FINDINGS, err)
        self.assertTrue(any(cmd[0] == "reaver" for cmd in commands))
        self.assertIn("87654321", out)


class AdminCheckDelegationTest(RunCliMixin, unittest.TestCase):
    def test_delegates_to_router_config_xray(self):
        import router_config_xray as xray
        fake = {
            "target": "http://192.0.2.1",
            "vulnerable_indicators": True,
            "summary": "Potential unauthenticated sensitive config exposure detected.",
            "recovered_credentials": {
                "admin_username": "admin", "admin_password": "AdminSecret123",
                "wifi_ssid": "TestWiFi", "wifi_password": "WifiKey123",
            },
            "paths": [{"url": "http://192.0.2.1/config.xml", "status": 200,
                       "verdict": "LIKELY_EXPOSED_UNAUTH_CONFIG"}],
        }
        with mock.patch.object(xray, "check_target", return_value=fake) as check:
            code, out, err = self.run_quiet(["--admin-check", "--target", "192.0.2.1",
                                             "--no-color"])
        self.assertEqual(code, wp.EXIT_FINDINGS, err)
        self.assertIn("admin_password", out)
        self.assertIn("AdminSecret123", out)
        self.assertIn("wifi_password", out)
        self.assertIn("WifiKey123", out)
        self.assertIn("T1557.004", out)
        self.assertEqual(check.call_count, 1)
        self.assertEqual(check.call_args[0][0], "http://192.0.2.1")
        self.assertIn("/config.xml", check.call_args[0][1])

    def test_verify_login_delegated_once(self):
        import router_config_xray as xray
        fake = {
            "target": "http://192.0.2.2", "vulnerable_indicators": True,
            "recovered_credentials": {"admin_username": "admin",
                                      "admin_password": "AdminSecret123"},
            "paths": [],
        }
        with mock.patch.object(xray, "check_target", return_value=fake), \
             mock.patch.object(xray, "verify_login",
                               return_value={"verdict": "VALID_CREDENTIAL"}) as login:
            code, out, err = self.run_quiet(["--admin-check", "--target", "192.0.2.2",
                                             "--verify-login", "--no-color"])
        self.assertEqual(code, wp.EXIT_FINDINGS, err)
        self.assertEqual(login.call_count, 1)
        self.assertIn("VALID_CREDENTIAL", out)

    def test_admin_check_without_findings_is_clean(self):
        import router_config_xray as xray
        fake = {"target": "http://192.0.2.3", "vulnerable_indicators": False,
                "recovered_credentials": {}, "paths": [], "summary": "No exposure."}
        with mock.patch.object(xray, "check_target", return_value=fake):
            code, out, err = self.run_quiet(["--admin-check", "--target", "192.0.2.3",
                                             "--no-color"])
        self.assertEqual(code, wp.EXIT_CLEAN, err)
        self.assertIn("no credentials disclosed", out)

    def test_xray_failure_is_clean_error(self):
        import router_config_xray as xray
        with mock.patch.object(xray, "check_target", side_effect=RuntimeError("network down")):
            code, out, err = self.run_quiet(["--admin-check", "--target", "192.0.2.4",
                                             "--no-color"])
        self.assertEqual(code, wp.EXIT_ERROR)
        self.assertIn("error:", err)
        self.assertNotIn("Traceback", err + out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
