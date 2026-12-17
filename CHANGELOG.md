# Changelog

All notable changes to this project are documented here.

## [2.3.1] - 2026-12-17

### Added
- **Credential reuse & strength watch:** `analyze_credential_watch()` correlates all recovered secrets and flags the same password reused across admin/Wi-Fi/TR-069/WAN, plus short, numeric-only, common/default and account-name-containing values. Shown in terminal (`WATCH` section), JSON (`results[].credential_watch`) and `wifi-probe --admin-check`; masked by `--redact`.
- **Project logo:** `assets/logo.svg` (router, X-ray beam, WiFi waves and key), embedded in the README and used as the visual identity for both commands.

### Security / hygiene
- Replaced every example credential with clearly fictional randomized values. No real device passwords, SSIDs, serial numbers or ACS details remain in the repository, generated metadata or documentation examples. Repository history was rewritten to remove earlier occurrences.

### Tests
- Added reuse, weak-secret, redaction and report-integration tests; both built-in self-tests and the full unit suite pass.

## [2.3.0] - 2026-12-17

### Added
- **Multi-vendor config parsing:** `detect_schema()` identifies TR-069/DslCpeConfig, OpenWrt UCI, Huawei, JSON, INI, generic XML and generic key=value dialects; detected profiles appear in terminal output and JSON (`schema_profiles`).
- `generic_extract()` handles UCI `option` blocks, JSON keys, INI sections and arbitrary `key=value` exports, pairing SSIDs with the most wireless-specific key available. `merge_wifi_lists()` preserves vendor-prefixed keys such as `X_HW_WlKey`.
- New decode hints: hex, URL-encoded and HTML-entity values, in addition to base64/XOR.
- **Packaging:** `pyproject.toml` now installs two console commands, `router-config-xray` and `wifi-probe`; both modules ship in the wheel.

### Notes
- Best-effort by design: detection is dialect-aware but not exhaustive; absence of findings is not proof of safety.
- Compatibility tests added for OpenWrt UCI, JSON, INI and Huawei-style configs without changing SCTY/TG2212 behaviour.

## [2.2.0] - 2026-12-17

### Added
- **Consolidated credentials view:** `collect_credentials()` normalizes admin, Wi-Fi, user, service, TR-069 and WAN credentials into one list, with Wi-Fi SSID/password and admin username/password surfaced first in the terminal report.
- **`--creds-only`:** print only recovered credentials (no banner, scoring or sections) for use in scripts; combines with `--redact`.
- **Wi-Fi password audit:** `assess_wifi()` flags short, numeric-only and missing pre-shared keys plus WEP usage; explicitly disabled WLANs are skipped. Results appear in the terminal and at `results[].wifi_assessment` in JSON.
- **`--verify-login` (opt-in active check):** `verify_login()` submits the single recovered admin password (base64 `wd`, as used by the observed `ty_httpd` login form) to `login.cgi` and reports `VALID_CREDENTIAL` / `REJECTED` / `INCONCLUSIVE`. No brute force or spraying; off by default. `--login-path` overrides the endpoint.
- **`--save-raw DIR`:** persist each raw response and a `.sha256` sidecar; raw bytes are stripped from serialized reports via `strip_raw_bodies()` and listed under `raw_artifacts` in JSON.
- Credentials are now present in JSON reports as `results[].recovered_credentials` and are masked by `--redact`.

### Fixed
- WLANs with no `Enable` tag were displayed as `DISABLED`; they now show `ENABLE STATE UNKNOWN`, and `TRUE`/`false` variants are handled correctly.
- Wi-Fi credential entries are only emitted when an actual key/password was recovered, avoiding noise from disabled placeholder SSIDs.

### Tests
- 32 unit tests (was 24), including credential consolidation, Wi-Fi heuristics, `--creds-only`, redaction of the credentials view, and raw-body stripping. Built-in `--self-test` extended to 9 checks. CI matrix remains Python 3.8-3.12.

## [2.1.2] - 2026-11-19

### Fixed
- **CI runner failure on setup-python:** `ubuntu-latest` now resolves to Ubuntu 26.04, which has no Python 3.8/3.9 builds in the setup-python version manifest. Pinned the job to `ubuntu-24.04`, where every matrix version (3.8-3.12) is published. Verified against the official versions manifest.

## [2.1.1] - 2026-11-19

### Fixed
- **CI/CD and `make demo` failure:** the demo intentionally exits `2` when findings are detected, which GitHub Actions (bash `-e`) and `make` treated as a failed step. Both now explicitly accept exit codes `0` and `2` using an `|| code=$?` pattern that works under `-e`.
- Resource leak in `fetch()`: HTTP error responses are now closed after reading (removed `ResourceWarning`).
- Test output noise and `ResourceWarning`s in tests: CLI tests capture stdout/stderr and test files use context managers.

### Tests
- 24 unit tests (+2 new): findings exit code is `2`, clean file exit code is `0`.
- Full CI step sequence verified locally under `bash -e -o pipefail`; all `make` targets pass.

## [2.1.0] - 2026-11-19

### Added
- `pyproject.toml` and `make install`: one-command install into a local `.venv` that provides a `router-config-xray` command (works under PEP 668 / Kali / Debian).
- Friendly, traceback-free errors for missing files, empty target lists, and invalid `--timeout` / `--concurrency`; exit code `130` on interrupt.
- Redirects are now reported but never followed, keeping every request on the authorized host.

### Fixed
- The `fetch()` docstring claimed redirects were not followed; the behavior now matches.

### Tests
- 22 unit tests (+5 new) covering clean CLI errors and local redirect handling.

## [2.0.0] - 2026-11-19

### Added
- `--demo` mode: run the bundled fictional config through the full pipeline with zero network/file setup.
- `--outdir`: write JSON, HTML and Markdown reports in one command.
- `--paths-file`: combine a custom endpoint wordlist with the built-in paths.
- `--concurrency N`: parallel read-only endpoint probing with a live TTY progress bar.
- Heuristic **exposure score** (0-100, `INFO` to `CRITICAL`) with human-readable reasons - informational, not CVSS.
- Session dashboard: target/endpoint/finding counts, elapsed time, top score, next steps.
- Full unit test suite (`tests/`, 17 tests) plus built-in `--self-test`.
- GitHub Actions CI matrix (Python 3.8 - 3.12) and `Makefile`.
- `CHANGELOG.md`.

### Changed
- Terminal UI rework: bright banner, verdict badges, labeled sections, exposure meter, wrapped boxes.
- HTML report is now a dark themed dashboard with score bars and severity cards; Markdown report uses summary tables.
- Base64 secrets now surface their decoded value as the primary `recovered` view.
- README rewritten around a 30-second demo, feature table and explicit compatibility limits.

### Fixed
- Secret recovery for printable base64 values (previously left the encoded string as `recovered`).
- `write_markdown()` nested `block()` closure could raise `UnboundLocalError`.
- LAN section printed a raw Python dict instead of readable key/value rows.

### Security / project
- Repository recreated under `Mr-Nobody-Anonymous` with all commits authored/committed by that account.
- No third-party dependencies; read-only behavior unchanged.

## [1.2.0]

- Initial public release: read-only config endpoint probing, tolerant extraction, terminal/JSON/HTML/Markdown reports, `--redact`.
