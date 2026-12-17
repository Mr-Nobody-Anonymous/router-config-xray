<div align="center">

<img src="assets/logo.svg" alt="router-config-xray / wifi-probe logo" width="300">

```
██╗  ██╗███████╗██████╗ ██╗   ██╗██╗      ██████╗ ██████╗ ███████╗███████╗██╗  ██╗
╚██╗██╔╝██╔════╝██╔══██╗██║   ██║██║     ██╔═══██╗██╔══██╗██╔════╝██╔════╝╚██╗██╔╝
 ╚███╔╝ ███████╗██████╔╝██║   ██║██║     ██║   ██║██████╔╝█████╗   ███████╗ ╚███╔╝ 
 ██╔██╗ ██╔════╝██╔══██╗██║   ██║██║     ██║   ██║██╔══██╗██╔══╝   ╚════██║ ██╔██╗ 
██╔╝ ██╗███████╗██║  ██║╚██████╔╝███████╗╚██████╔╝██║  ██║███████╗███████╗██╔╝ ██╗
╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚══════╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝╚══════╝╚═╝  ╚═╝
```

**X-ray vision for exposed router configs - read-only, evidence-ready, and built for authorized testing.**

**What this is:** a proof-of-concept security auditor for an **unauthenticated configuration-disclosure vulnerability in Tianyi (SCTY) TG2212-class GPON routers** — one unauthenticated `GET /config.xml` can reveal the admin password, Wi-Fi PSK and TR-069 credentials. It also ships `wifi-probe`, a companion app for authorized Wi-Fi testing. Use only on devices you own or are explicitly authorized to assess.

![read-only](https://img.shields.io/badge/mode-read--only-2ea44f)
![login-check](https://img.shields.io/badge/login--check-opt--in-orange)
![wifi](https://img.shields.io/badge/wifi-app-WPA%2FWPA2%20%7C%20WEP%20%7C%20WPS-e57011)
![vendors](https://img.shields.io/badge/configs-TR--069%20%7C%20OpenWrt%20%7C%20JSON%20%7C%20INI%20%7C%20XML-1f6feb)
![python](https://img.shields.io/badge/python-3.8%2B-blue)
![deps](https://img.shields.io/badge/dependencies-none-brightgreen)
![reports](https://img.shields.io/badge/reports-terminal%20%7C%20JSON%20%7C%20HTML%20%7C%20Markdown-6f42c1)
![license](https://img.shields.io/badge/license-MIT-lightgrey)

> [!] AUTHORIZED USE ONLY - devices/networks you own or have explicit written permission to test.
> See [SECURITY.md](SECURITY.md).

</div>

---

## What it does (in one paragraph)

Some routers/CPEs serve their **entire configuration file** over plain HTTP with **no login**. One reachable file can expose admin passwords, Wi-Fi keys, remote-management (TR-069/ACS) credentials, WAN/PPPoE details, and device identifiers. `router-config-xray` checks for those endpoints with **read-only GET requests** (or parses a local dump), shows exactly what leaks in a flashy terminal UI, and writes evidence reports.

Version 2.3 adds a **single consolidated credentials view** that puts the two things people usually need first — the **Wi-Fi network password** and the **router admin password** — at the top of the output, plus `--creds-only` for scripting, a **Wi-Fi password-strength audit** (short / numeric-only / open / WEP), an **opt-in single admin login check** (`--verify-login`) to see whether a recovered password is actually valid, **raw evidence capture with SHA-256 sidecars** (`--save-raw`), and **multi-vendor config parsing** (TR-069/DslCpeConfig, OpenWrt UCI, Huawei, JSON, INI and generic key=value/XML).

The same install also ships **`wifi-probe`**, a companion app that scans, captures and tests Wi-Fi networks (WPA/WPA2, WEP, WPS, WPA3 reporting) and can run the admin-config check against a gateway — see [the WiFi app section](#wifi-testing-app-wifi-probe).

**Default mode is still strictly read-only: no login, no brute force, no state changes, no firmware flashing.** The active login check exists only behind the explicit `--verify-login` flag and submits exactly one recovered credential — it never sprays or guesses.

## 30-second demo

No network, no setup — just the bundled fictional sample:

```bash
python3 router_config_xray.py --demo
```

You'll see a colorized banner, a per-endpoint verdict, parsed sections (device, accounts, Wi-Fi, TR-069, WAN, LAN), an informational **exposure score**, and a session summary. Try `python3 router_config_xray.py --demo --no-color` in a pipe, or `--redact` to mask secrets.

## Install & run (60 seconds)

Python 3.8+, standard library only — nothing to download except the repo.

```bash
# 1. clone
git clone https://github.com/Mr-Nobody-Anonymous/router-config-xray.git
cd router-config-xray

# 2. verify it works (no network, fictional data)
python3 router_config_xray.py --demo

# 3. see all options
python3 router_config_xray.py --help
```

Optional: install a `router-config-xray` command in a local virtualenv (works on Kali/Debian too):

```bash
make install                         # creates .venv/ — no dependencies downloaded
.venv/bin/router-config-xray --demo
.venv/bin/wifi-probe --demo          # WiFi companion app (offline demo)
```

If `--demo` shows the banner and a verdict, your install is good.

## Usage

```bash
# Safe offline demo (fictional data, zero network)
python3 router_config_xray.py --demo

# Analyze a config file you are authorized to review
python3 router_config_xray.py --file samples/decoy_config.xml

# Scan one authorized target (default: GET /config.xml)
python3 router_config_xray.py --target 192.168.0.1

# Probe the full read-only endpoint wordlist, 8 parallel workers
python3 router_config_xray.py --target 192.168.0.1 --all-paths --concurrency 8

# Scan many targets, compact output, secrets masked
python3 router_config_xray.py --targets-file hosts.txt --quiet --redact

# Custom path list + write every report format at once
python3 router_config_xray.py -t 192.168.0.1 --paths-file my_paths.txt --outdir ./evidence

# NEW: print just the recovered credentials (admin + Wi-Fi first) - great for scripts
python3 router_config_xray.py --file dump.xml --creds-only
python3 router_config_xray.py -t 192.168.0.1 --creds-only --json creds.json

# NEW: check whether the recovered admin password actually works (one POST, opt-in)
python3 router_config_xray.py -t 192.168.0.1 --verify-login

# NEW: keep the raw config bytes and a sha256 sidecar as evidence
python3 router_config_xray.py -t 192.168.0.1 --save-raw ./evidence

# NEW: share-safe credentials output
python3 router_config_xray.py --file dump.xml --creds-only --redact

# Introspection / QA
python3 router_config_xray.py --list-paths
python3 router_config_xray.py --self-test
make test
```

**Exit codes:** `0` = no clear indicators, `2` = indicators detected, `1` = usage/input error, `130` = interrupted.

**Input errors are friendly** — a missing file, empty targets list, or invalid `--timeout` / `--concurrency` prints `error: ...` instead of a Python traceback.

**Redirects:** the scanner reports a 3xx response but never follows it, so every request stays on the host you authorized.

## Features

| Feature | What it gives you |
|---|---|
| **Flashy terminal UI** | Gradient banner, verdict badges, colored sections, progress bar during scans, exposure meter, boxed session summary. Auto-disables in pipes / `NO_COLOR` / `--no-color`. |
| **Parallel read-only probing** | `--concurrency N` checks many endpoints at once with a live progress bar; deterministic result ordering. |
| **Tolerant extraction** | XML parsing with regex fallback — works even when the config is malformed or uses a vendor-specific schema. |
| **Secret recovery hints** | Raw value plus printable view, hex, and base64/XOR-style decode hints where applicable. |
| **Heuristic exposure score** | 0-100 score (`INFO` to `CRITICAL`) with the reasons behind it. Informational only - **not CVSS**. |
| **Four report formats** | Terminal, `--json`, `--html` (dark themed with cards), `--md`; `--outdir` writes all three at once. |
| **Share-safe mode** | `--redact` masks secret values everywhere, including report files. |
| **Flexible input** | `--demo`, `--file`, `--target`, `--targets-file`, `--paths`, `--paths-file`, `--all-paths`. |
| **Consolidated credentials view** | `RECOVERED CREDENTIALS` section plus `--creds-only`: admin username/password, Wi-Fi SSID/password, then user/service/TR-069/WAN credentials. |
| **Wi-Fi password audit** | Heuristic notes for short keys, numeric-only keys, missing keys/open networks and WEP, with explicitly disabled SSIDs skipped. |
| **Opt-in login verification** | `--verify-login` submits the *single* recovered admin password to `login.cgi` and reports `VALID_CREDENTIAL` / `REJECTED` / `INCONCLUSIVE`. |
| **Raw evidence capture** | `--save-raw DIR` writes each raw response and a `.sha256` sidecar; raw bytes are stripped from JSON/HTML/Markdown reports. |
| **Reuse & strength watch (NEW)** | Cross-correlates recovered secrets; flags password reuse across categories plus short/numeric/default/account-name patterns. |
| **Multi-vendor parsing** | Auto-detects TR-069/DslCpeConfig, OpenWrt UCI, Huawei, JSON, INI and generic XML/key=value configs; hex/URL/HTML decode hints. |
| **WiFi companion app** | `wifi-probe` scans, captures, recovers and tests WiFi networks and reuses the config-disclosure check; passive by default. |
| **Self-checks & tests** | `--self-test` runs internal checks; `make test` runs the full unit suite for both commands. |
| **Zero dependencies** | Standard library only — easy to audit, easy to run anywhere. |

## New in 2.2 - credentials, Wi-Fi audit, verification

### 1. One view for the Wi-Fi password *and* the admin password

The scanner still prints every parsed section, but it now also builds a normalized credential list and surfaces the headline values immediately. **All example values below are randomly generated fictional data — no real credentials are included in this repository:**

```text
  CRED  RECOVERED CREDENTIALS
  .............................
            admin username: admin
            admin password: Xr7Qv2Lm9
                 wifi SSID: DemoNet-9F3A
             wifi password: Kp4Tn8Ws3
           total recovered: 7 {'admin': 1, 'user': 1, 'service': 1, 'tr069': 2, 'wan': 1, 'wifi': 1}
```

`--creds-only` prints exactly this (no banner, no scoring) and is safe to pipe into other tools:

```text
# http://192.168.1.1
  admin_username : admin
  admin_password : Xr7Qv2Lm9
  wifi_ssid      : DemoNet-9F3A
  wifi_password  : Kp4Tn8Ws3
  [admin] Web admin account: user=admin pass=Xr7Qv2Lm9
  [wifi] WiFi SSID DemoNet-9F3A: user=DemoNet-9F3A pass=Kp4Tn8Ws3
  ...
```

Every recovered value is the *best plaintext view* produced by the existing decode logic (raw, base64, XOR-style). Add `--redact` to mask all of it before sharing a report.

### 2. Wi-Fi password-strength audit

For each enabled (or state-unknown) WLAN the tool emits heuristic notes such as:

```text
    ! WiFi security notes (heuristic):
      [MEDIUM] DemoNet-9F3A: numeric-only pre-shared key (low entropy, easily brute-forced)
      [HIGH]   OfficeNet: short pre-shared key (6 chars)
      [HIGH]   Guest: no pre-shared key found (possible open network)
```

These are **observations about the exposed config**, not a proof of exploitability. Networks explicitly marked disabled are skipped so the output stays signal-heavy. The same data is in the JSON report under `results[].wifi_assessment`.

### 3. Admin login verification (opt-in)

Read-only discovery can tell you a password was *disclosed*; `--verify-login` tells you whether it is *currently valid*. It POSTs the recovered username and a base64-encoded `wd` field to `login.cgi` (the scheme used by the observed `ty_httpd` firmware), then classifies the response:

| Verdict | Meaning |
|---|---|
| `VALID_CREDENTIAL` | HTTP 200 management page returned, no login redirect |
| `LIKELY_VALID_CREDENTIAL` | HTTP 200 non-login page, weaker confirmation |
| `REJECTED` | HTTP 401/403 or a `login.html` / "incorrect" redirect |
| `NO_ADMIN_PASSWORD_RECOVERED` | Nothing to test |
| `INCONCLUSIVE` | Network error or unclassifiable response |

**This is the only network action beyond a GET, and it is off by default.** It performs one request with one recovered password — no wordlists, no spraying, no lockout-style brute force. Use `--login-path` if the device uses a different endpoint.

### 4. Raw evidence with hashes

`--save-raw ./evidence` stores each successful response as `<host>__<path>` next to a `.sha256` sidecar, and lists them in the JSON report under `raw_artifacts`. Raw bytes are removed from the serialized reports first, so JSON/HTML/Markdown stay clean while the on-disk artifact preserves exactly what the device returned.

## Reuse & strength watch (NEW in v2.3.1)

One password reused across the admin panel, Wi-Fi, TR-069 and WAN turns a single disclosure into several independent paths back into the network. The new `analyze_credential_watch()` pass runs over every recovered credential and flags:

- **CRITICAL — reuse:** the same password appears in more than one category (e.g. admin + Wi-Fi + WAN). Each finding lists the categories involved.
- **WEAK — short, numeric-only, common/default** (`admin`, `123456`, `password`, …), or a password that contains its own account name.
- **NO_WATCH_FLAGS** when nothing notable is found.

It appears as a `WATCH` section in the terminal report, in JSON at `results[].credential_watch`, and as a one-line summary in `wifi-probe --admin-check`. Values are masked by `--redact`. This is heuristic correlation of *exposed* material, not a live password test.

```text
  WATCH  REUSE / STRENGTH WATCH
  ..................................
    [CRITICAL] same password reused across admin, wifi -> SharedPass42
    [HIGH] Web admin account: short (<8 chars)
```

## Multi-vendor config support (v2.3)

The parser now auto-detects the config dialect and runs three passes: the original vendor-specific extraction, a schema-aware pass, and a schema-tolerant key/value pass. The detected profiles are printed as `schema: ...` and stored in the JSON report at `results[].paths[].analysis.schema_profiles`.

| Detected profile | Typical input | What is recovered |
|---|---|---|
| `tr069_dslcpe` | SCTY/TG2212-class CPE, `DslCpeConfig` XML | Admin, user, service, Wi-Fi, TR-069, WAN/PPPoE, LAN |
| `openwrt_uci` | OpenWrt `/etc/config/*` dumps | `config wifi-iface` SSID, `option key`/`wpapsk`, encryption |
| `huawei` | Huawei/HG-style XML (`X_HW_*`, `AuthInfo`) | Admin and `X_HW_WlKey` Wi-Fi credentials |
| `json_config` | JSON config/backup exports | Nested admin, Wi-Fi and WAN credentials by key name |
| `ini_config` | INI/section-style configs | `[SYSTEM]` admin and `[WIFI]` PSK pairs |
| `generic_xml_wlan` / `generic_kv` | Other XML or `key=value` dumps | Any SSID/password/username-like fields with decode hints |

Secrets are recognized across tag names, UCI `option` lines, JSON keys and `key=value` lines. Additional decoders were added for **hex**, **URL-encoded** and **HTML-entity** values alongside the existing base64/XOR hints. WLAN records from all passes are merged by SSID so a vendor-prefixed key (e.g. `X_HW_WlKey`) is not dropped in favour of an SSID-only match.

If a format is not recognized, `--all-paths` still probes common backup/export endpoints and the generic credential sweep reports anything password/PSK-like it can find. Detection is best-effort — absence of findings is not proof a device is safe.

## WiFi testing app (`wifi-probe`)

A second command is installed from the same package. It is for **authorized** WiFi testing: passive survey, handshake/PMKID capture, offline recovery, WPS checks, and the same router config disclosure test through `router_config_xray`.

```bash
# List WiFi interfaces and monitor-mode capability
wifi-probe --interfaces

# Passively enumerate networks (BSSID, SSID, channel, security, signal)
wifi-probe --scan wlan0

# Capture a WPA/WPA2 handshake or PMKID (passive by default)
wifi-probe --capture --interface wlan0 --bssid AA:BB:CC:DD:EE:FF --channel 6 --output ./cap

# Offline password recovery from a capture
wifi-probe --crack --capture ./cap/handshake.cap --wordlist /usr/share/wordlists/rockyou.txt

# WPS status / PIN check (opt-in)
wifi-probe --wps --interface wlan0 --bssid AA:BB:CC:DD:EE:FF

# Gateway config disclosure + admin/WiFi credentials, optionally verify admin login
wifi-probe --admin-check --target 192.168.1.1 --verify-login

# Fully offline proof with fictional data (no WiFi hardware or tools required)
wifi-probe --demo --no-color
wifi-probe --self-test
```

> **Passive by default.** `--capture` never deauthenticates clients unless you explicitly pass `--active`. `--crack` only reads a capture file you already have. WPA3-SAE networks are reported as not offline-crackable with this method — the app does not claim a crack it cannot perform.

The app uses the native tools already on the machine (`iw`, `airodump-ng`, `airmon-ng`, `aircrack-ng`, `hcxpcapngtool`, `hashcat`, `wash`, `reaver`, `nmcli`) and degrades gracefully when any are missing. It is standard-library only and never starts a daemon or writes outside the output directory you specify.

**ATT&CK/detection pairing:** WiFi credential access (T1557.004 / T1110) ↔ detect deauthentication frames from an unexpected MAC, unusual 4-way handshake volume, and WPS PIN attempts in wireless IDS/AP logs.

## What it extracts (when present)

| Area | Examples |
|---|---|
| Device fingerprint | Vendor/model, serial, MAC/OUI, HW/SW versions, access type |
| Admin / web account | Management username and password material |
| User GUI account | Limited/non-admin account details |
| Service accounts | FTP / Telnet / SSH credentials |
| Wi-Fi / WLAN | SSIDs, state, security/auth/cipher, PSKs/keys |
| TR-069 / ACS / CWMP | ACS URL, credentials, periodic inform, connection-request settings |
| WAN / PPPoE / IP | Credentials (with decode hints), external IP, DNS, gateway, MAC, VLAN |
| LAN | DHCP range, interface IP, subnet, lease time |
| Generic sweep | Other password / key / PSK-like fields |

## How it works

1. **Plan** — show target count, endpoint count, workers, timeout.
2. **Probe** — parallel read-only `GET` requests (or read one local file).
3. **Detect** — evaluate HTTP status + config/secret markers (`DslCpeConfig`, TR-069 structures, …).
4. **Parse** — tolerant XML + regex field mapping, with secret decode hints.
5. **Consolidate** — normalize admin/Wi-Fi/user/service/TR-069/WAN credentials into one view; audit Wi-Fi keys.
6. **Optional active step** — with `--verify-login`, test the single recovered admin password once.
7. **Score & report** — verdicts, fingerprint hints, impact notes, exposure meter, evidence files (and raw artifacts with hashes when requested).

## Compatibility (be honest about this)

**This is not a universal router scanner.** Paths, schemas and field names vary by vendor/model/firmware.

- **Primary observed profile (authorized testing):** SCTY **TG2212-class GPON gateway/CPE** devices with a `ty_httpd`-style web interface exposing unauthenticated `GET /config.xml` in **`DslCpeConfig`** (TR-069/CWMP-style XML).
- **Best-effort elsewhere:** `--all-paths` probes common config/backup/export endpoints across router families; generic markers may detect or partially extract on other devices — or find nothing. Results are **not guaranteed** on untested hardware.

## Remediation (if you find exposure)

1. Restrict/remove unauthenticated access to config/backup/export endpoints; require strong auth and limit to trusted management networks.
2. Disable WAN-side management; enforce firewall/ACL controls.
3. Rotate exposed secrets (admin/service passwords, Wi-Fi keys, TR-069 credentials) and check for unauthorized changes.
4. Apply vendor/ISP firmware updates and review TR-069/ACS exposure.
5. Monitor for unexpected config, DNS, forwarding or client changes.

## Project layout

```text
.
├── router_config_xray.py      # config exposure scanner (presentation -> extraction -> reporting -> CLI)
├── wifi_probe.py              # WiFi survey / capture / recovery / WPS / admin-check app
├── assets/
│   └── logo.svg               # project logo (router + X-ray beam + WiFi + key)
├── tests/
│   ├── test_router_config_xray.py   # config scanner unit tests
│   └── test_wifi_probe.py           # WiFi app unit tests
├── samples/
│   └── decoy_config.xml       # fictional sample config (safe demo)
├── examples/
│   ├── decoy_report.json      # generated report examples (fictional)
│   ├── decoy_report.html
│   └── decoy_report.md
├── .github/workflows/ci.yml   # test matrix (Python 3.8 - 3.12)
├── Makefile                   # test / lint / selftest / demo / clean
├── README.md
├── SECURITY.md
├── CONTRIBUTING.md
├── CHANGELOG.md
├── LICENSE
└── requirements.txt           # intentionally empty: stdlib only
```

## Contributing & security

- Contributions welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).
- Found a security issue in **this project**? See [SECURITY.md](SECURITY.md).
- Reports may contain real secrets — use `--redact` before sharing. Bundled samples are **fictional decoy data**.

## Disclaimer

Provided for educational and authorized security-auditing purposes. No warranty; no guarantee all exposures will be detected. You are responsible for lawful, authorized use.
