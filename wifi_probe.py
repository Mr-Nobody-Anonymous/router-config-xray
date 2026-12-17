#!/usr/bin/env python3
"""
wifi-probe - authorized WiFi reconnaissance and credential-testing helper.

WHAT IT DOES (authorized security testing only)
  - Enumerates WiFi interfaces and their capabilities (iw / iwconfig / sysfs).
  - Passively scans for networks and parses airodump-ng CSV into structured
    records with a detected security type.
  - Captures WPA/WPA2 handshakes or PMKID (and WEP IVs) using the aircrack-ng
    suite, optionally sending a deauthentication burst ONLY with --active.
  - Cracks captured PSK passwords offline with aircrack-ng or hashcat.
  - Enumerates WPS-enabled APs with wash and (only with --active) tests WPS PIN
    with reaver against a single authorized BSSID.
  - Delegates gateway / router unauthenticated config-disclosure checks to the
    sibling ``router_config_xray`` module (imported, not duplicated).

WHAT IT DOES NOT DO
  - No transmitting, deauthentication or WPS PIN attempts unless --active is
    explicitly supplied. No daemons, no interface reconfiguration, no writes
    outside paths the user names (--output DIR, --json FILE, --md FILE).
  - WPA3-SAE / OWE: offline PSK cracking does not apply; this tool reports the
    security type but never claims to have cracked such a network.

Pure Python 3.8+ standard library. Native tools are invoked via subprocess only
when present (checked with shutil.which) and missing tools produce clear errors
instead of tracebacks. --demo and --self-test need no tools or hardware.

Use only on networks and devices you own or have explicit written permission
to test.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

VERSION = "1.0.1"
TOOL_NAME = "wifi-probe"

EXIT_CLEAN = 0
EXIT_FINDINGS = 2
EXIT_ERROR = 1

# Tools this module may invoke (all optional; checked with shutil.which).
TOOL_IW = "iw"
TOOL_IWCONFIG = "iwconfig"
TOOL_IP = "ip"
TOOL_NMCLI = "nmcli"
TOOL_AIRODUMP = "airodump-ng"
TOOL_AIRMON = "airmon-ng"
TOOL_AIREPLAY = "aireplay-ng"
TOOL_AIRCRACK = "aircrack-ng"
TOOL_HCXPCAP = "hcxpcapngtool"
TOOL_HASHCAT = "hashcat"
TOOL_WASH = "wash"
TOOL_REAVER = "reaver"
TOOL_WIFITE = "wifite"
ALL_TOOLS = [
    TOOL_IW, TOOL_IWCONFIG, TOOL_IP, TOOL_NMCLI, TOOL_AIRODUMP, TOOL_AIRMON,
    TOOL_AIREPLAY, TOOL_AIRCRACK, TOOL_HCXPCAP, TOOL_HASHCAT, TOOL_WASH,
    TOOL_REAVER, TOOL_WIFITE,
]

# Bounded execution windows so no tool runs forever.
SCAN_SECONDS = 20
CAPTURE_SECONDS = 30
CRACK_SECONDS = 120
WPS_SCAN_SECONDS = 20
WPS_ATTACK_SECONDS = 60

AUTHORIZED_USE_ONLY = (
    "AUTHORIZED USE ONLY: test only networks and devices you own or have explicit "
    "written permission to assess. Passive modes transmit nothing; --active "
    "enables deauthentication / WPS PIN attempts and must never be used against "
    "third-party networks."
)

ATTACK_NOTE = (
    "ATT&CK / detection note: WiFi credential access maps to T1557.004 "
    "(Wi-Fi adversary-in-the-middle) and T1110 (offline brute force / password "
    "cracking). Detect it via deauthentication/disassociation frames from a "
    "rogue MAC, anomalous 4-way handshake patterns (unusual EAPOL timing or "
    "repeat retransmissions), and repeated WPS PIN attempts."
)

EXAMPLES = """examples:
  wifi-probe --interfaces                       list WiFi interfaces/capabilities
  wifi-probe --scan                             passive scan on first WiFi interface
  wifi-probe --scan wlan0                       passive scan on a named interface
  wifi-probe --capture --interface wlan0 --bssid AA:BB:CC:DD:EE:FF \\
      --channel 6 --output ./evidence           capture handshake/PMKID (no transmit)
  wifi-probe --capture ... --active             ALSO send a deauth burst (authorized only)
  wifi-probe --crack --capture cap.pcapng --wordlist words.txt --tool aircrack
  wifi-probe --wps --interface wlan0             passive WPS AP enumeration (wash)
  wifi-probe --wps --interface wlan0 --bssid AA:BB:CC:DD:EE:FF --active
  wifi-probe --admin-check --target 192.168.0.1 [--verify-login]
  wifi-probe --demo --no-color                  fully offline simulated pipeline
  wifi-probe --self-test                        internal checks (no tools/hardware)

""" + AUTHORIZED_USE_ONLY + "\n" + ATTACK_NOTE

PALETTE = {
    "reset": "\033[0m", "bold": "\033[1m", "dim": "\033[2m",
    "red": "\033[31m", "green": "\033[32m", "yellow": "\033[33m",
    "cyan": "\033[36m", "bright_red": "\033[91m", "bright_green": "\033[92m",
}


class CliError(Exception):
    """A user-facing error that must be reported without a traceback."""


# ---------------------------------------------------------------------------
# Presentation helpers
# ---------------------------------------------------------------------------

def color_enabled(no_color: bool = False) -> bool:
    return not no_color


def c(text: Any, color: str = "", enable: bool = True, bold: bool = False) -> str:
    value = str(text)
    if not enable:
        return value
    parts = []
    if color and color in PALETTE:
        parts.append(PALETTE[color])
    if bold:
        parts.append(PALETTE["bold"])
    if not parts:
        return value
    return "".join(parts) + value + PALETTE["reset"]


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def show_banner(enable: bool) -> None:
    print(c("%s %s - authorized WiFi security testing" % (TOOL_NAME, VERSION),
            "bright_cyan", enable, bold=True))
    print(c(AUTHORIZED_USE_ONLY, "dim", enable))
    print(c("=" * 72, "dim", enable))


def print_footer(enable: bool) -> None:
    print(c("-" * 72, "dim", enable))
    print(c(ATTACK_NOTE, "dim", enable))


# ---------------------------------------------------------------------------
# Tool execution (never raises; always degrades gracefully)
# ---------------------------------------------------------------------------

def _to_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def run_command(argv: List[str], timeout: float = 60.0,
                cwd: Optional[str] = None) -> Dict[str, Any]:
    """Run a native tool with captured output; return a result dict, never raise."""
    try:
        proc = subprocess.run(
            list(argv), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, errors="replace", timeout=timeout, cwd=cwd,
        )
        return {
            "ok": proc.returncode == 0, "code": proc.returncode,
            "out": proc.stdout or "", "err": proc.stderr or "", "error": None,
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "ok": False, "code": None,
            "out": _to_text(exc.stdout), "err": _to_text(exc.stderr),
            "error": "timed out after %ss" % timeout,
        }
    except FileNotFoundError:
        return {"ok": False, "code": None, "out": "", "err": "",
                "error": "tool not found: %s" % (argv[0] if argv else "<none>")}
    except OSError as exc:
        return {"ok": False, "code": None, "out": "", "err": "",
                "error": "%s: %s" % (type(exc).__name__, exc)}
    except Exception as exc:  # defensive: never leak a traceback from a tool
        return {"ok": False, "code": None, "out": "", "err": "",
                "error": "unexpected %s: %s" % (type(exc).__name__, exc)}


def tool_path(name: str) -> Optional[str]:
    try:
        return shutil.which(name)
    except Exception:
        return None


def require_tools(names: List[str]) -> None:
    missing = [name for name in names if not tool_path(name)]
    if missing:
        raise CliError(
            "required tool(s) not found: %s. Install them (e.g. aircrack-ng / "
            "wireless-tools / iw) or use a passive/offline mode." % ", ".join(missing)
        )


# ---------------------------------------------------------------------------
# Parsing helpers (pure functions)
# ---------------------------------------------------------------------------

_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")


def is_bssid(value: str) -> bool:
    return bool(_MAC_RE.match((value or "").strip()))


def valid_channel(value: Any) -> bool:
    try:
        channel = int(value)
    except (TypeError, ValueError):
        return False
    return 1 <= channel <= 196


def _as_bool(value: Any) -> bool:
    return str(value or "").strip().lower() in ("1", "yes", "true", "on", "wep")


def detect_security_type(fields: Dict[str, Any]) -> str:
    """Detect a network security type from airodump-ng-style fields.

    Recognises WPA3-SAE/OWE, WPA2, WPA, WEP and OPEN (plus UNKNOWN). Most
    specific types win, e.g. 'WPA1 WPA2' is reported as WPA2.
    """
    enc = str(fields.get("encryption") or "").lower()
    cipher = str(fields.get("cipher") or "").lower()
    auth = str(fields.get("auth") or "").lower()
    blob = " ".join(part for part in (enc, cipher, auth) if part)
    privacy = bool(fields.get("privacy"))

    if any(token in blob for token in ("sae", "wpa3", "owe")):
        return "WPA3-SAE"
    if any(token in blob for token in ("wpa2", "ccmp", "rsn", "aes")):
        return "WPA2"
    if any(token in blob for token in ("wpa1", "wpa", "tkip")):
        return "WPA"
    if "wep" in blob:
        return "WEP"
    if not privacy and (not blob.strip() or "opn" in blob or "open" in blob):
        return "OPEN"
    return "UNKNOWN"


def supports_offline_psk_crack(security: str) -> bool:
    """Only pre-WPA3 PSK / WEP networks have an applicable offline crack path."""
    return security in ("WPA", "WPA2", "WEP")


def parse_airodump_csv(text: str) -> List[Dict[str, Any]]:
    """Parse airodump-ng CSV (AP section) into structured network records.

    Tolerates both the modern CSV header and the legacy short header, and skips
    the station/client section entirely.
    """
    networks: List[Dict[str, Any]] = []
    ap_columns: Optional[Dict[str, int]] = None
    in_stations = False

    try:
        rows = list(csv.reader(io.StringIO(text or "")))
    except (csv.Error, TypeError, ValueError):
        return networks

    for row in rows:
        if not row or not any(cell.strip() for cell in row):
            continue
        cells = [cell.strip() for cell in row]
        lowered = [cell.lower() for cell in cells]

        if "bssid" in lowered:
            if "station mac" in lowered:
                in_stations = True
                ap_columns = None
            else:
                in_stations = False
                ap_columns = {}
                for index, name in enumerate(lowered):
                    # Modern airodump CSV repeats names ('Cipher' and 'CIPHER',
                    # 'Authentication' and 'AUTH'); the later, discrete column
                    # is the structured one, so let the last occurrence win.
                    ap_columns[name] = index
            continue

        if ap_columns is None or in_stations:
            continue
        if not is_bssid(cells[0]):
            continue

        def field(*names: str) -> str:
            for name in names:
                index = ap_columns.get(name)  # type: ignore[union-attr]
                if index is not None and index < len(cells):
                    return cells[index]
            return ""

        ssid = field("ssid", "essid")
        try:
            channel = int(field("channel", "chan"))
        except (TypeError, ValueError):
            channel = None
        try:
            signal = int(field("power", "signal", "pwr", "rssi"))
        except (TypeError, ValueError):
            signal = None

        encryption = field("enc", "encryption")
        cipher = field("cipher")
        auth = field("auth", "authentication")
        privacy = (_as_bool(field("privacy")) or _as_bool(field("wep"))
                   or bool(encryption) and encryption.lower() not in ("opn", "open", ""))

        record: Dict[str, Any] = {
            "bssid": cells[0], "ssid": ssid, "channel": channel,
            "encryption": encryption, "cipher": cipher, "auth": auth,
            "signal": signal, "privacy": privacy,
        }
        record["security"] = detect_security_type(record)
        networks.append(record)
    return networks


def parse_iw_dev(text: str) -> List[Dict[str, Any]]:
    """Parse `iw dev` output into interface records."""
    interfaces: List[Dict[str, Any]] = []
    phy = ""
    current: Optional[Dict[str, Any]] = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        if line.startswith("phy#"):
            phy = line[4:].strip()
            continue
        if line.startswith("Interface "):
            if current:
                interfaces.append(current)
            current = {
                "name": line.split(None, 1)[1].strip(), "phy": phy,
                "addr": "", "type": "unknown", "source": "iw",
            }
            continue
        if current is None:
            continue
        if line.startswith("addr "):
            current["addr"] = line.split(None, 1)[1].strip()
        elif line.startswith("type "):
            current["type"] = line.split(None, 1)[1].strip()
        elif line.startswith("ifindex "):
            current["ifindex"] = line.split(None, 1)[1].strip()
    if current:
        interfaces.append(current)
    return interfaces


def parse_iwconfig(text: str) -> List[Dict[str, Any]]:
    """Parse `iwconfig` output into interface records."""
    interfaces: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None
    for raw in (text or "").splitlines():
        if not raw.strip():
            continue
        if not raw[0].isspace():
            if current:
                interfaces.append(current)
            name = raw.split(None, 1)[0]
            current = {
                "name": name, "type": "unknown", "addr": "", "phy": "",
                "source": "iwconfig", "details": {},
            }
        if current is None:
            continue
        lowered = raw.lower()
        if "mode:" in lowered:
            current["type"] = raw[lowered.index("mode:") + 5:].split()[0].strip(":, ").lower()
        if "essid:" in lowered:
            current["details"]["essid"] = raw[lowered.index("essid:") + 6:].split()[0].strip('":')
        if "access point:" in lowered:
            candidate = raw[lowered.index("access point:") + 13:].split()[0]
            if is_bssid(candidate):
                current["addr"] = candidate
        if "tx-power=" in lowered:
            current["details"]["tx_power"] = raw[lowered.index("tx-power=") + 9:].split()[0]
    if current:
        interfaces.append(current)
    return interfaces


def parse_nmcli_output(text: str) -> List[Dict[str, Any]]:
    """Parse `nmcli -t -f DEVICE,TYPE,HWADDR device` output."""
    interfaces: List[Dict[str, Any]] = []
    for raw in (text or "").splitlines():
        parts = raw.split(":", 2)
        if len(parts) < 2 or parts[1].strip().lower() != "wifi":
            continue
        interfaces.append({
            "name": parts[0].strip(), "type": "managed",
            "addr": parts[2].strip() if len(parts) > 2 else "",
            "phy": "", "source": "nmcli",
        })
    return interfaces


def parse_ip_link_output(text: str) -> List[Dict[str, Any]]:
    """Parse `ip -o link show` output, keeping likely wireless NICs."""
    interfaces: List[Dict[str, Any]] = []
    pattern = re.compile(r"^\d+:\s+([^:@]+):.*?link/(?:ether|nlmon)\s+([0-9a-fA-F:]{17})")
    for raw in (text or "").splitlines():
        match = pattern.match(raw.strip())
        if not match:
            continue
        name = match.group(1).strip()
        if not re.match(r"^(wlan|wlp|wifi|wireless)", name):
            continue
        interfaces.append({"name": name, "type": "managed", "addr": match.group(2),
                           "phy": "", "source": "ip"})
    return interfaces


def interfaces_from_sysfs() -> List[Dict[str, Any]]:
    """Read-only Linux fallback: detect wireless NICs under /sys/class/net."""
    found: List[Dict[str, Any]] = []
    try:
        names = sorted(os.listdir("/sys/class/net"))
    except OSError:
        return found
    for name in names:
        try:
            wireless = os.path.isdir(os.path.join("/sys/class/net", name, "wireless"))
            with open(os.path.join("/sys/class/net", name, "address"), "r",
                      encoding="utf-8") as handle:
                address = handle.read().strip()
        except OSError:
            continue
        if wireless:
            found.append({"name": name, "type": "managed", "addr": address,
                          "phy": "", "source": "sysfs"})
    return found


def enumerate_interfaces(run: Callable[..., Dict[str, Any]] = run_command
                         ) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Enumerate WiFi interfaces using the best available native tool."""
    interfaces: List[Dict[str, Any]] = []
    notes: List[str] = []

    if tool_path(TOOL_IW):
        result = run([TOOL_IW, "dev"], timeout=15)
        if result.get("error"):
            notes.append("iw: %s" % result["error"])
        else:
            interfaces = parse_iw_dev(result.get("out", ""))
    else:
        notes.append("iw not found")

    if not interfaces and tool_path(TOOL_IWCONFIG):
        result = run([TOOL_IWCONFIG], timeout=15)
        if result.get("error"):
            notes.append("iwconfig: %s" % result["error"])
        else:
            interfaces = parse_iwconfig(result.get("out", ""))
    elif not interfaces:
        notes.append("iwconfig not found")

    if not interfaces and tool_path(TOOL_NMCLI):
        result = run([TOOL_NMCLI, "-t", "-f", "DEVICE,TYPE,HWADDR", "device"], timeout=15)
        if result.get("error"):
            notes.append("nmcli: %s" % result["error"])
        else:
            interfaces = parse_nmcli_output(result.get("out", ""))
    elif not interfaces:
        notes.append("nmcli not found")

    if not interfaces and tool_path(TOOL_IP):
        result = run([TOOL_IP, "-o", "link", "show"], timeout=15)
        if result.get("error"):
            notes.append("ip: %s" % result["error"])
        else:
            interfaces = parse_ip_link_output(result.get("out", ""))
    elif not interfaces:
        notes.append("ip not found")

    if not interfaces:
        interfaces = interfaces_from_sysfs()
    return interfaces, notes


def available_tools() -> List[str]:
    """Return the native tools present on this host (includes wifite)."""
    return [name for name in ALL_TOOLS if tool_path(name)]


def parse_wash_output(text: str) -> List[Dict[str, Any]]:
    """Parse wash WPS AP enumeration output."""
    targets: List[Dict[str, Any]] = []
    for raw in (text or "").splitlines():
        parts = raw.split()
        if len(parts) < 2 or not is_bssid(parts[0]):
            continue
        try:
            channel = int(parts[1])
        except (TypeError, ValueError):
            channel = None
        target: Dict[str, Any] = {"bssid": parts[0], "channel": channel}
        for token in parts[2:]:
            if re.match(r"^\d+\.\d+$", token):
                target["wps_version"] = token
                break
        target["locked"] = "yes" in raw.lower() and "locked" in raw.lower()
        target["essid"] = " ".join(parts[-1:]) if len(parts) > 5 else ""
        targets.append(target)
    return targets


def parse_aircrack_output(text: str) -> Optional[str]:
    """Return the recovered key from aircrack-ng output, if any."""
    match = re.search(r"KEY\s+FOUND!\s*\[\s*(.*?)\s*\]", text or "", re.IGNORECASE)
    if not match:
        return None
    key = match.group(1).strip()
    return key if key else "(hex key)"


def parse_hashcat_output(text: str) -> Optional[str]:
    """Return the cracked password from hashcat output, if any."""
    for line in (text or "").splitlines():
        match = re.match(r"^\s*[0-9a-fA-F]{16,}\s*:\s*(.+?)\s*$", line)
        if match:
            return match.group(1)
    return None


def parse_reaver_pin(text: str) -> Optional[str]:
    match = re.search(r"\b(?:WPS\s+)?PIN\s*:\s*'?\s*([0-9]{8})\b", text or "",
                      re.IGNORECASE)
    return match.group(1) if match else None


def security_from_capture_name(path: str) -> str:
    """Best-effort security hint from a capture filename (for WPA3 reporting)."""
    lower = os.path.basename(path or "").lower()
    if "wpa3" in lower or "sae" in lower:
        return "WPA3-SAE"
    if "wep" in lower:
        return "WEP"
    if "wpa2" in lower:
        return "WPA2"
    if "wpa" in lower:
        return "WPA"
    return "UNKNOWN"


# ---------------------------------------------------------------------------
# Demo data (fully fictional, no tools or hardware)
# ---------------------------------------------------------------------------

DEMO_NETWORKS: List[Dict[str, Any]] = [
    {"bssid": "AA:BB:CC:DD:EE:01", "ssid": "Corp-Guest", "channel": 6,
     "encryption": "WPA2", "cipher": "CCMP", "auth": "PSK", "signal": -52,
     "privacy": True, "security": "WPA2"},
    {"bssid": "AA:BB:CC:DD:EE:02", "ssid": "Lab-Legacy-WEP", "channel": 11,
     "encryption": "WEP", "cipher": "WEP", "auth": "Open", "signal": -67,
     "privacy": True, "security": "WEP"},
    {"bssid": "AA:BB:CC:DD:EE:03", "ssid": "OpenHotspot", "channel": 1,
     "encryption": "OPN", "cipher": "", "auth": "", "signal": -74,
     "privacy": False, "security": "OPEN"},
    {"bssid": "AA:BB:CC:DD:EE:04", "ssid": "WPA3-Secure", "channel": 36,
     "encryption": "WPA3", "cipher": "CCMP", "auth": "SAE", "signal": -60,
     "privacy": True, "security": "WPA3-SAE"},
    {"bssid": "AA:BB:CC:DD:EE:05", "ssid": "OldRouter", "channel": 6,
     "encryption": "WPA1", "cipher": "TKIP", "auth": "PSK", "signal": -80,
     "privacy": True, "security": "WPA"},
]

DEMO_CAPTURE: Dict[str, Any] = {
    "file": "/demo/corp-guest_wpa2_handshake.pcapng",
    "bssid": "AA:BB:CC:DD:EE:01",
    "ssid": "Corp-Guest",
    "security": "WPA2",
    "handshake": True,
    "pmkid": True,
    "wordlist": "/demo/words.txt",
    "password": "wpa2demo123",  # fictional credential for pipeline validation
    "tool": "aircrack-ng (simulated)",
}


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def build_report(mode: str, **data: Any) -> Dict[str, Any]:
    report: Dict[str, Any] = {
        "tool": TOOL_NAME, "version": VERSION, "mode": mode,
        "generated_at_utc": utc_now(),
        "authorized_use_only": AUTHORIZED_USE_ONLY,
        "attack_and_detection": ATTACK_NOTE,
    }
    report.update(data)
    return report


def print_networks(networks: List[Dict[str, Any]], enable: bool) -> None:
    if not networks:
        print(c("  no networks parsed", "yellow", enable))
        return
    print(c("  %-20s %-18s %4s %-10s %6s %s" %
            ("SSID", "BSSID", "CH", "SECURITY", "SIGNAL", "CIPHER"),
            "cyan", enable, bold=True))
    for net in networks:
        print("  %-20s %-18s %4s %-10s %6s %s" % (
            net.get("ssid", "")[:20], net.get("bssid", ""),
            net.get("channel") if net.get("channel") is not None else "-",
            net.get("security", "UNKNOWN"),
            ("%s" % net["signal"]) if net.get("signal") is not None else "-",
            net.get("cipher", "") or "-",
        ))
    for security in sorted({net.get("security") for net in networks}):
        if security in ("WPA3-SAE", "OPEN"):
            if security == "WPA3-SAE":
                print(c("  note: WPA3-SAE/OWE - offline PSK cracking does not apply.",
                        "yellow", enable))
            else:
                print(c("  note: OPEN network - no password to recover; report only.",
                        "dim", enable))


def write_json(report: Dict[str, Any], path: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, ensure_ascii=False)


def write_markdown(report: Dict[str, Any], path: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    lines: List[str] = [
        "# %s %s report" % (TOOL_NAME, report.get("version", VERSION)),
        "",
        "- Mode: `%s`" % report.get("mode", ""),
        "- Generated (UTC): %s" % report.get("generated_at_utc", ""),
        "",
        "> %s" % report.get("authorized_use_only", AUTHORIZED_USE_ONLY),
        "",
    ]
    networks = report.get("networks") or []
    if networks:
        lines += ["## Networks", "",
                  "| SSID | BSSID | CH | Security | Signal | Cipher |",
                  "|---|---|---:|---|---:|---|"]
        for net in networks:
            lines.append("| %s | %s | %s | %s | %s | %s |" % (
                net.get("ssid", ""), net.get("bssid", ""),
                net.get("channel") if net.get("channel") is not None else "-",
                net.get("security", "UNKNOWN"),
                net.get("signal") if net.get("signal") is not None else "-",
                net.get("cipher", "") or "-"))
        lines.append("")
    capture = report.get("capture")
    if capture:
        lines += ["## Capture", ""]
        for key, value in capture.items():
            lines.append("- %s: %s" % (key, value))
        lines.append("")
    creds = report.get("recovered_credentials")
    if creds:
        lines += ["## Recovered credentials", ""]
        for key in ("admin_username", "admin_password", "wifi_ssid", "wifi_password"):
            if key in creds:
                lines.append("- %s: %s" % (key, creds[key]))
        lines.append("")
    lines += ["## ATT&CK / detection", "", report.get("attack_and_detection", ATTACK_NOTE), ""]
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))


def emit_outputs(args: argparse.Namespace, report: Dict[str, Any], enable: bool) -> None:
    for path in (args.json_out, args.md_out):
        if not path:
            continue
        if path.lower().endswith(".json"):
            write_json(report, path)
            label = "JSON"
        else:
            write_markdown(report, path)
            label = "Markdown"
        print(c("  %s report: %s" % (label, path), "dim", enable))


# ---------------------------------------------------------------------------
# CLI modes
# ---------------------------------------------------------------------------

def _first_wireless_interface() -> Optional[str]:
    interfaces, _ = enumerate_interfaces()
    for interface in interfaces:
        if interface.get("name"):
            return str(interface["name"])
    return None


def _mode_interfaces(args: argparse.Namespace, enable: bool) -> int:
    interfaces, notes = enumerate_interfaces()
    print(c("Detected WiFi interfaces:", "cyan", enable, bold=True))
    for interface in interfaces:
        label = "%s (%s)" % (interface.get("name", "?"), interface.get("source", "?"))
        print("  %-24s type=%-10s addr=%-18s" % (
            label, interface.get("type", "?"), interface.get("addr") or "-"))
    for note in notes:
        print(c("  note: %s" % note, "dim", enable))
    print(c("  available native tools: %s" % (", ".join(available_tools()) or "none"),
            "dim", enable))
    if not interfaces:
        raise CliError("no wireless interface found; install iw/wireless-tools or pass an interface explicitly")
    return EXIT_CLEAN


def _mode_scan(args: argparse.Namespace, enable: bool) -> int:
    interface = (args.scan or "").strip() if args.scan is not None else ""
    if not interface:
        interface = _first_wireless_interface() or ""
    if not interface:
        raise CliError("--scan needs an interface (no wireless interface detected)")
    require_tools([TOOL_AIRODUMP])

    with tempfile.TemporaryDirectory(prefix="wifi-probe-scan-") as tmpdir:
        prefix = os.path.join(tmpdir, "scan")
        command = [TOOL_AIRODUMP, "--write", prefix, "--output-format", "csv", interface]
        print(c("  running: %s" % " ".join(command), "dim", enable))
        result = run_command(command, timeout=SCAN_SECONDS)
        csv_path = prefix + ".csv"
        if not os.path.exists(csv_path):
            detail = result.get("error") or (result.get("err") or "").strip()
            raise CliError("airodump-ng produced no CSV%s; is %s in monitor mode?" % (
                (": " + detail) if detail else "", interface))
        with open(csv_path, "r", encoding="utf-8", errors="replace") as handle:
            networks = parse_airodump_csv(handle.read())

    print(c("  %d network(s) discovered" % len(networks), "bright_green", enable))
    print_networks(networks, enable)
    report = build_report("passive-scan", interface=interface,
                          networks=networks, count=len(networks),
                          tool=TOOL_AIRODUMP)
    emit_outputs(args, report, enable)
    print_footer(enable)
    return EXIT_CLEAN


def _mode_capture(args: argparse.Namespace, enable: bool) -> int:
    if not args.interface:
        raise CliError("--capture requires --interface IFACE")
    if not is_bssid(args.bssid or ""):
        raise CliError("--capture requires a valid --bssid (e.g. AA:BB:CC:DD:EE:FF)")
    if not valid_channel(args.channel):
        raise CliError("--channel must be an integer between 1 and 196")
    if not args.output:
        raise CliError("--capture requires --output DIR to store capture files")
    if args.active:
        require_tools([TOOL_AIRODUMP, TOOL_AIRMON, TOOL_AIREPLAY])
    else:
        require_tools([TOOL_AIRODUMP])

    outdir = os.path.abspath(args.output)
    os.makedirs(outdir, exist_ok=True)
    channel = int(args.channel)
    prefix = os.path.join(outdir, "capture_%s_ch%d" % (
        args.bssid.replace(":", "").lower(), channel))
    command = [TOOL_AIRODUMP, "--bssid", args.bssid, "--channel", str(channel),
               "--write", prefix, "--output-format", "pcapng", args.interface]
    print(c("  capture target: %s ch%d on %s (timeout %ds)" % (
        args.bssid, channel, args.interface, CAPTURE_SECONDS), "cyan", enable))
    print(c("  running: %s" % " ".join(command), "dim", enable))
    result = run_command(command, timeout=CAPTURE_SECONDS)

    try:
        files = sorted(name for name in os.listdir(outdir)
                       if name.startswith(os.path.basename(prefix)))
    except OSError:
        files = []
    active_detail: Optional[Dict[str, Any]] = None
    if args.active:
        # Read-only preflight: airmon-ng check reports processes that may
        # interfere. We never start/stop monitor mode on the user's behalf.
        preflight = run_command([TOOL_AIRMON, "check"], timeout=15)
        print(c("  --active: sending deauthentication burst to %s (authorized only)" %
                args.bssid, "yellow", enable, bold=True))
        deauth = run_command([TOOL_AIREPLAY, "--deauth", "5", "-a", args.bssid,
                              args.interface], timeout=15)
        active_detail = {"tool": TOOL_AIREPLAY, "code": deauth.get("code"),
                         "error": deauth.get("error"),
                         "airmon_preflight_error": preflight.get("error")}

    error = result.get("error")
    if error and not str(error).startswith("timed out"):
        raise CliError("airodump-ng failed: %s" % error)

    capture = {
        "interface": args.interface, "bssid": args.bssid, "channel": channel,
        "output_dir": outdir, "files": files, "active": bool(args.active),
        "active_detail": active_detail, "tool": TOOL_AIRODUMP,
        "stop_reason": error or "completed",
    }
    if files:
        print(c("  capture file(s): %s" % ", ".join(files), "bright_green", enable))
    else:
        print(c("  no capture file written (check monitor mode and RF proximity)",
                "yellow", enable))
    report = build_report("capture", capture=capture)
    emit_outputs(args, report, enable)
    print_footer(enable)
    return EXIT_CLEAN


def _mode_crack(args: argparse.Namespace, enable: bool) -> int:
    capture_file = args.capture if isinstance(args.capture, str) else None
    if not capture_file:
        raise CliError("--crack requires --capture FILE")
    if not args.wordlist:
        raise CliError("--crack requires --wordlist FILE")
    tool = (args.tool or "aircrack").lower()
    if tool not in ("aircrack", "hashcat"):
        raise CliError("--tool must be 'aircrack' or 'hashcat'")
    if not os.path.isfile(capture_file):
        raise CliError("capture file not found: %s" % capture_file)
    if not os.path.isfile(args.wordlist):
        raise CliError("wordlist file not found: %s" % args.wordlist)

    security = security_from_capture_name(capture_file)
    if security == "WPA3-SAE":
        print(c("  WPA3-SAE/OWE: offline PSK cracking does not apply; no crack claimed.",
                "yellow", enable, bold=True))
        report = build_report("crack", capture=capture_file, wordlist=args.wordlist,
                              tool=tool, security=security, password=None)
        emit_outputs(args, report, enable)
        print_footer(enable)
        return EXIT_CLEAN

    password: Optional[str] = None
    detail: Dict[str, Any] = {"tool": tool, "capture": capture_file,
                              "wordlist": args.wordlist, "security": security}
    if tool == "aircrack":
        require_tools([TOOL_AIRCRACK])
        result = run_command([TOOL_AIRCRACK, "-w", args.wordlist, capture_file],
                             timeout=CRACK_SECONDS)
        password = parse_aircrack_output(result.get("out", ""))
        detail["error"] = result.get("error")
        detail["output_tail"] = result.get("out", "")[-2000:]
    else:
        require_tools([TOOL_HCXPCAP, TOOL_HASHCAT])
        hash_file = os.path.splitext(os.path.abspath(capture_file))[0] + ".hc22000"
        converted = run_command([TOOL_HCXPCAP, "-o", hash_file, capture_file],
                                timeout=60)
        if converted.get("error") or not os.path.exists(hash_file):
            raise CliError("hcxpcapngtool could not convert the capture: %s" %
                           (converted.get("error") or "no hash file produced"))
        result = run_command([TOOL_HASHCAT, "-m", "22000", hash_file, args.wordlist,
                              "--potfile-disable"], timeout=CRACK_SECONDS)
        password = parse_hashcat_output(result.get("out", ""))
        detail["hash_file"] = hash_file
        detail["error"] = result.get("error")
        detail["output_tail"] = result.get("out", "")[-2000:]

    report = build_report("crack", password=password, **detail)
    if password:
        print(c("  KEY FOUND: %s" % password, "bright_green", enable, bold=True))
    else:
        print(c("  no password recovered from this capture/wordlist", "yellow", enable))
    emit_outputs(args, report, enable)
    print_footer(enable)
    return EXIT_FINDINGS if password else EXIT_CLEAN


def _mode_wps(args: argparse.Namespace, enable: bool) -> int:
    if not args.interface:
        raise CliError("--wps requires --interface IFACE")
    # Validate arguments before tool availability so the error is deterministic
    # on hosts that do not have wash/aircrack-ng installed (e.g. CI runners).
    if args.active and not is_bssid(args.bssid or ""):
        raise CliError("--wps --active requires a valid --bssid")
    require_tools([TOOL_WASH])
    result = run_command([TOOL_WASH, "-i", args.interface], timeout=WPS_SCAN_SECONDS)
    if result.get("error") and not str(result["error"]).startswith("timed out"):
        raise CliError("wash failed: %s" % result["error"])
    targets = parse_wash_output(result.get("out", ""))
    print(c("  WPS-enabled AP(s): %d" % len(targets), "cyan", enable, bold=True))
    for target in targets:
        print("  %-18s ch=%-4s version=%-6s locked=%-5s %s" % (
            target["bssid"], target.get("channel") or "-",
            target.get("wps_version", "-"),
            "yes" if target.get("locked") else "no", target.get("essid", "")))

    detail: Dict[str, Any] = {
        "interface": args.interface, "bssid": args.bssid,
        "targets": targets, "active": bool(args.active),
    }
    pin: Optional[str] = None
    if args.active:
        if not is_bssid(args.bssid or ""):
            raise CliError("--wps --active requires a valid --bssid")
        require_tools([TOOL_REAVER])
        print(c("  --active: WPS PIN test against %s (authorized only)" % args.bssid,
                "yellow", enable, bold=True))
        attack = run_command([TOOL_REAVER, "-i", args.interface, "-b", args.bssid,
                              "--no-color"], timeout=WPS_ATTACK_SECONDS)
        pin = parse_reaver_pin(attack.get("out", ""))
        detail["reaver"] = {"code": attack.get("code"), "error": attack.get("error"),
                            "output_tail": attack.get("out", "")[-2000:]}
        detail["wps_pin"] = pin
        if pin:
            print(c("  WPS PIN recovered: %s" % pin, "bright_green", enable, bold=True))
        else:
            print(c("  no WPS PIN recovered by reaver", "yellow", enable))
    emit_outputs(args, build_report("wps", **detail), enable)
    print_footer(enable)
    return EXIT_FINDINGS if pin else EXIT_CLEAN


def _mode_admin_check(args: argparse.Namespace, enable: bool) -> int:
    if not args.target:
        raise CliError("--admin-check requires --target IP/host")
    try:
        import router_config_xray as xray  # delegated: no logic duplicated here
    except ImportError as exc:
        raise CliError("sibling module router_config_xray is unavailable: %s" % exc)

    try:
        base = xray.normalize_target(args.target)
        paths = list(xray.DEFAULT_PATHS)
        user_agent = "%s/%s (authorized-test)" % (TOOL_NAME, VERSION)
        result = xray.check_target(base, paths, args.timeout, user_agent, 6)
        creds = result.get("recovered_credentials") or {}
        login = None
        if args.verify_login and creds.get("admin_password"):
            login = xray.verify_login(
                base,
                {"username": creds.get("admin_username"),
                 "password": creds.get("admin_password")},
                args.timeout, user_agent, "/login.cgi",
            )
    except Exception as exc:
        raise CliError("router_config_xray check failed: %s: %s" %
                       (type(exc).__name__, exc))

    print(c("  target: %s" % base, "cyan", enable, bold=True))
    for key in ("admin_username", "admin_password", "wifi_ssid", "wifi_password"):
        if key in creds:
            print("  %-16s : %s" % (key, creds[key]))
    if not creds:
        print(c("  no credentials disclosed by the checked endpoints", "green", enable))
    if login:
        print("  login_verification : %s" % login.get("verdict", "NOT_TESTED"))
    watch = result.get("credential_watch") or {}
    if watch.get("reuse") or watch.get("weak"):
        print("  credential_watch   : reuse=%d weak=%d (%s)" %
              (len(watch.get("reuse", [])), len(watch.get("weak", [])),
               watch.get("verdict", "WATCH")))

    report = build_report(
        "admin-check", target=base, vulnerable=bool(result.get("vulnerable_indicators")),
        summary=result.get("summary", ""), recovered_credentials=creds,
        login_verification=login,
        credential_watch=watch,
        endpoints=[{"url": entry.get("url"), "status": entry.get("status"),
                    "verdict": entry.get("verdict")}
                   for entry in result.get("paths", [])],
    )
    emit_outputs(args, report, enable)
    print_footer(enable)
    findings = (bool(result.get("vulnerable_indicators"))
                or bool(creds.get("admin_password") or creds.get("wifi_password")))
    return EXIT_FINDINGS if findings else EXIT_CLEAN


def _mode_demo(args: argparse.Namespace, enable: bool) -> int:
    print(c("  OFFLINE DEMO - fictional networks, no tools or hardware used",
            "bright_cyan", enable, bold=True))
    print(c("Passive scan results:", "cyan", enable))
    print_networks(DEMO_NETWORKS, enable)

    print(c("Simulated capture / offline crack:", "cyan", enable))
    record = DEMO_CAPTURE
    print("  capture          : %s" % record["file"])
    print("  handshake/pmkid  : %s / %s" % (record["handshake"], record["pmkid"]))
    print("  security         : %s" % record["security"])
    print("  tool             : %s" % record["tool"])
    print(c("  KEY FOUND: %s" % record["password"], "bright_green", enable, bold=True))
    print(c("  note: WPA3-SAE/OWE offline PSK cracking does not apply; "
            "no crack claimed for WPA3-Secure.", "yellow", enable))
    print(c("  note: OPEN network - report only, no password to recover.", "dim", enable))

    report = build_report(
        "demo", networks=DEMO_NETWORKS, count=len(DEMO_NETWORKS),
        capture=record, recovered_credentials={
            "wifi_ssid": record["ssid"], "wifi_password": record["password"],
        },
        password=record["password"], simulated=True,
    )
    emit_outputs(args, report, enable)
    print_footer(enable)
    return EXIT_FINDINGS


# ---------------------------------------------------------------------------
# Self-test and CLI
# ---------------------------------------------------------------------------

def self_test() -> int:
    """Internal sanity checks; no network, no hardware, no native tools."""
    checks: List[Tuple[str, bool]] = []

    sample_csv = (
        "BSSID,First seen,Last seen,Channel,Speed,Cipher,Authentication,Power,"
        "RX Quality,TX Quality,Beacons,# Data,#/s,MB,ENC,CIPHER,AUTH,WEP,"
        "LAN IP,ID Length,SSID\n"
        "AA:BB:CC:DD:EE:01,2026-01-01 00:00:00,2026-01-01 00:00:10,6,54,"
        "CCMP PSK,PSK,-50,50,50,100,5,0,54e,WPA2,CCMP,PSK,,0.0.0.0,7,Corp-Guest\n"
        "AA:BB:CC:DD:EE:03,2026-01-01 00:00:00,2026-01-01 00:00:10,1,54,,,"
        "-70,40,40,100,5,0,54e,OPN,,,0.0.0.0,11,OpenHotspot\n"
        "BSSID,Station MAC,First seen,Last seen,Power,RX Quality,TX Quality,"
        "Beacons,# Data,#/s,MB,ID Length,SSID,Not associated\n"
        "AA:BB:CC:DD:EE:01,11:22:33:44:55:66,2026-01-01 00:00:00,"
        "2026-01-01 00:00:10,-45,60,60,0,10,0,54e,0,,client\n"
    )
    parsed = parse_airodump_csv(sample_csv)
    checks.append(("parse airodump APs", len(parsed) == 2))
    checks.append(("parse skips stations", all(is_bssid(n["bssid"]) and
                                               n["ssid"] != "client" for n in parsed)))
    checks.append(("parse fields", parsed[0]["ssid"] == "Corp-Guest" and
                   parsed[0]["channel"] == 6 and parsed[0]["signal"] == -50))
    checks.append(("detect WPA2", parsed[0]["security"] == "WPA2"))
    checks.append(("detect OPEN", parsed[1]["security"] == "OPEN"))

    checks.append(("detect WPA3-SAE", detect_security_type(
        {"encryption": "WPA3", "cipher": "CCMP", "auth": "SAE", "privacy": True})
        == "WPA3-SAE"))
    checks.append(("detect WEP", detect_security_type(
        {"encryption": "WEP", "cipher": "WEP", "auth": "Open", "privacy": True})
        == "WEP"))
    checks.append(("detect WPA", detect_security_type(
        {"encryption": "WPA1", "cipher": "TKIP", "auth": "PSK", "privacy": True})
        == "WPA"))
    checks.append(("wpa3 not crackable", not supports_offline_psk_crack("WPA3-SAE")))
    checks.append(("wpa2 crackable", supports_offline_psk_crack("WPA2")))

    iw_dev = ("phy#0\n\tInterface wlan0\n\t\tifindex 3\n\t\twdev 0x1\n"
              "\t\taddr 00:11:22:33:44:55\n\t\ttype managed\n")
    iw_devs = parse_iw_dev(iw_dev)
    checks.append(("parse iw dev", len(iw_devs) == 1 and
                   iw_devs[0]["name"] == "wlan0" and
                   iw_devs[0]["addr"] == "00:11:22:33:44:55"))
    iwconfig = ("wlan0     IEEE 802.11  ESSID:off/any\n"
                "          Mode:Managed  Access Point: Not-Associated\n")
    iwconfigs = parse_iwconfig(iwconfig)
    checks.append(("parse iwconfig", len(iwconfigs) == 1 and
                   iwconfigs[0]["name"] == "wlan0" and
                   iwconfigs[0]["type"] == "managed"))
    nmcli = parse_nmcli_output("eth0:ethernet:00:11:22:33:44:00\n"
                               "wlan0:wifi:00:11:22:33:44:55\n")
    checks.append(("parse nmcli", len(nmcli) == 1 and
                   nmcli[0]["name"] == "wlan0" and
                   nmcli[0]["addr"] == "00:11:22:33:44:55"))
    ip_links = parse_ip_link_output(
        "2: eth0: <BROADCAST> mtu 1500 link/ether 00:11:22:33:44:00 brd ff:ff\n"
        "3: wlan0: <BROADCAST,MULTICAST> mtu 1500 link/ether 00:11:22:33:44:55 brd ff:ff\n")
    checks.append(("parse ip link", len(ip_links) == 1 and
                   ip_links[0]["name"] == "wlan0"))

    checks.append(("bssid validation", is_bssid("AA:BB:CC:DD:EE:01") and
                   not is_bssid("not-a-mac")))
    checks.append(("channel validation", valid_channel(6) and
                   not valid_channel("abc") and not valid_channel(0)))
    checks.append(("aircrack key parse", parse_aircrack_output(
        "KEY FOUND! [ wpa2demo123 ]") == "wpa2demo123"))
    checks.append(("hashcat key parse", parse_hashcat_output(
        "abc123deadbeef00:wpa2demo123") == "wpa2demo123"))
    checks.append(("reaver pin parse", parse_reaver_pin(
        "WPS PIN: '12345678'") == "12345678"))
    checks.append(("wash parse", len(parse_wash_output(
        "BSSID Channel RSSI WPS Version WPS Locked ESSID\n"
        "AA:BB:CC:DD:EE:09 6 -55 1.0 No TestNet")) == 1))
    checks.append(("wpa3 capture name", security_from_capture_name(
        "/tmp/wpa3_sae.cap") == "WPA3-SAE"))

    missing = run_command(["wifi-probe-no-such-tool-self-test"], timeout=1)
    checks.append(("missing tool is clean", missing.get("error") is not None and
                   missing.get("ok") is False))
    report = build_report("self-test", networks=DEMO_NETWORKS)
    checks.append(("report has notices",
                   "T1557.004" in report["attack_and_detection"] and
                   "AUTHORIZED USE ONLY" in report["authorized_use_only"]))
    checks.append(("all tools declared", len(ALL_TOOLS) >= 10))

    for name, passed in checks:
        print("  [%s] %s" % ("PASS" if passed else "FAIL", name))
    failed = [name for name, passed in checks if not passed]
    if failed:
        print("\n  %d check(s) failed" % len(failed))
        return EXIT_ERROR
    print("\n  All %d internal checks passed." % len(checks))
    return EXIT_CLEAN


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="Authorized WiFi recon, handshake/PMKID capture, offline "
                    "PSK cracking, WPS testing and gateway config-disclosure checks.",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    # Primary modes are mutually exclusive (enforced in _run so that
    # `--crack --capture FILE` may reuse --capture with a value).
    parser.add_argument("--interfaces", action="store_true",
                        help="enumerate WiFi interfaces and capabilities")
    parser.add_argument("--scan", nargs="?", const="", default=None, metavar="INTERFACE",
                        help="passively scan for networks (optional interface)")
    parser.add_argument("--capture", nargs="?", const=True, default=None, metavar="FILE",
                        help="capture mode (no value), or capture FILE with --crack")
    parser.add_argument("--crack", action="store_true",
                        help="crack a captured PSK/WEP password offline")
    parser.add_argument("--wps", action="store_true",
                        help="enumerate/test WPS (passive by default; --active for PIN test)")
    parser.add_argument("--admin-check", action="store_true",
                        help="check a gateway for unauthenticated config disclosure "
                             "(delegates to router_config_xray)")
    parser.add_argument("--demo", action="store_true",
                        help="fully offline simulated pipeline (no tools/hardware)")
    parser.add_argument("--self-test", action="store_true",
                        help="run internal checks and exit")

    parser.add_argument("--interface", help="WiFi interface for --capture/--wps")
    parser.add_argument("--bssid", help="target AP MAC (AA:BB:CC:DD:EE:FF)")
    parser.add_argument("--channel", help="WiFi channel for --capture")
    parser.add_argument("--output", help="output directory for capture files")
    parser.add_argument("--active", action="store_true",
                        help="OPT-IN: permit deauth (--capture) or WPS PIN (--wps); "
                             "never set for passive scans")
    parser.add_argument("--wordlist", help="wordlist file for --crack")
    parser.add_argument("--tool", choices=("aircrack", "hashcat"), default="aircrack",
                        help="offline cracker for --crack (default: aircrack)")
    parser.add_argument("--target", help="gateway IP/host for --admin-check")
    parser.add_argument("--verify-login", action="store_true",
                        help="OPT-IN single login verification via router_config_xray")
    parser.add_argument("--timeout", type=float, default=6.0,
                        help="HTTP timeout for --admin-check (default: 6)")
    parser.add_argument("--json", dest="json_out", help="write a JSON report to FILE")
    parser.add_argument("--md", dest="md_out", help="write a Markdown report to FILE")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    parser.add_argument("--version", action="version", version="%s %s" % (TOOL_NAME, VERSION))
    return parser.parse_args(argv)


def _run(args: argparse.Namespace) -> int:
    enable = color_enabled(args.no_color)
    show_banner(enable)

    selected = []
    if args.interfaces:
        selected.append("--interfaces")
    if args.scan is not None:
        selected.append("--scan")
    if args.capture is True:
        selected.append("--capture")
    if args.crack:
        selected.append("--crack")
    if args.wps:
        selected.append("--wps")
    if args.admin_check:
        selected.append("--admin-check")
    if args.demo:
        selected.append("--demo")
    if args.self_test:
        selected.append("--self-test")
    if len(selected) > 1:
        raise CliError("primary modes are mutually exclusive: %s" % ", ".join(selected))
    if not selected:
        raise CliError("supply a primary mode (--interfaces, --scan, --capture, --crack, "
                       "--wps, --admin-check, --demo or --self-test); see --help")

    if args.self_test:
        return self_test()
    if args.demo:
        return _mode_demo(args, enable)
    if args.interfaces:
        return _mode_interfaces(args, enable)
    if args.scan is not None:
        return _mode_scan(args, enable)
    if args.capture is True:
        return _mode_capture(args, enable)
    if args.crack:
        return _mode_crack(args, enable)
    if args.wps:
        return _mode_wps(args, enable)
    if args.admin_check:
        return _mode_admin_check(args, enable)
    raise CliError("no primary mode selected")


def main(argv: Optional[List[str]] = None) -> int:
    """Console entry point: always returns an int, never raises a traceback."""
    try:
        args = parse_args(argv)
    except SystemExit as exc:
        code = int(exc.code or 0)
        return EXIT_CLEAN if code == 0 else EXIT_ERROR
    try:
        return _run(args)
    except CliError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
    except Exception as exc:
        print("error: %s: %s" % (type(exc).__name__, exc), file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
