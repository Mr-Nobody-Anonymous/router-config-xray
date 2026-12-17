<div align="center">

```
██╗  ██╗███████╗██████╗ ██╗   ██╗██╗      ██████╗ ██████╗ ███████╗███████╗██╗  ██╗
╚██╗██╔╝██╔════╝██╔══██╗██║   ██║██║     ██╔═══██╗██╔══██╗██╔════╝██╔════╝╚██╗██╔╝
 ╚███╔╝ ███████╗██████╔╝██║   ██║██║     ██║   ██║██████╔╝█████╗   ███████╗ ╚███╔╝ 
 ██╔██╗ ██╔════╝██╔══██╗██║   ██║██║     ██║   ██║██╔══██╗██╔══╝   ╚════██║ ██╔██╗ 
██╔╝ ██╗███████╗██║  ██║╚██████╔╝███████╗╚██████╔╝██║  ██║███████╗███████╗██╔╝ ██╗
╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚══════╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝╚══════╝╚═╝  ╚═╝
```

**X-ray vision for exposed router configs - read-only, evidence-ready, and built for authorized testing.**

![read-only](https://img.shields.io/badge/mode-read--only-2ea44f)
![login-check](https://img.shields.io/badge/login--check-opt--in-orange)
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

Version 2.2 adds a **single consolidated credentials view** that puts the two things people usually need first — the **Wi-Fi network password** and the **router admin password** — at the top of the output, plus `--creds-only` for scripting, a **Wi-Fi password-strength audit** (short / numeric-only / open / WEP), an **opt-in single admin login check** (`--verify-login`) to see whether a recovered password is actually valid, and **raw evidence capture with SHA-256 sidecars** (`--save-raw`).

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
| **Self-checks & tests** | `--self-test` runs internal checks; `make test` runs the 32-test unit suite. |
| **Zero dependencies** | Standard library only — easy to audit, easy to run anywhere. |

## New in 2.2 - credentials, Wi-Fi audit, verification

### 1. One view for the Wi-Fi password *and* the admin password

The scanner still prints every parsed section, but it now also builds a normalized credential list and surfaces the headline values immediately:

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
├── router_config_xray.py      # self-contained scanner (presentation -> extraction -> reporting -> CLI)
├── tests/
│   └── test_router_config_xray.py   # 32 standard-library unit tests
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
