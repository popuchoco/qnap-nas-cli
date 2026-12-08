# qnap-nas-cli

[![CI](https://github.com/popuchoco/qnap-nas-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/popuchoco/qnap-nas-cli/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[简体中文](README.zh-Hans.md) | [繁體中文](README.md)

> **Support scope:** Read-only QTS diagnostics CLI and MCP. The reviewed baseline is TS-431K / QTS 5.2.8; other models and firmware may return `unknown`. See the [compatibility table](COMPATIBILITY.md) and [observation data contract](docs/OBSERVATION_CONTRACT.md).
>
> **Support policy:** Only the latest `main` and the latest release are supported.
>
> **Mutations are not enabled:** There is no production mutation adapter, and MCP exposes neither a general-purpose shell nor arbitrary QTS API tools. The latest published release is `0.4.0`, installable with pipx or pip. `main` also contains unreleased Plex2Shell／legacy-ransomware audits and scheduled reports. They have not completed public-fixture review, are outside the `0.4.0` support contract, and have not been tagged as `0.5.0`. See the [installation guide](docs/INSTALL.md).

A safety-first QNAP QTS diagnostics CLI and read-only MCP server with no third-party Python runtime dependencies. It aims to give people and AI agents auditable evidence about NAS health instead of modifying RAID, disks, or network services without validation on real hardware.

The latest published release is `0.4.0`; the primary compatibility target is QTS 5.x on TS-431K. QTS CGI fields vary by model, firmware, and installed packages. Use `qts dump` to contribute a redacted compatibility sample.

## Current status

- The initial read-only diagnostics release was published to `main` on 2026-11-03.
- CI runs offline tests, Python bytecode compilation, and CLI smoke tests. Reviewed TS-431K File Station fixtures and QTS web `status`／`health` checks, as well as `repair plan`／`apply` returning `refused`, were validated on 2026-11-06. A second administrator account is still unverified, so the mutation gate remains closed. See [`docs/LIVE-DRY-RUN-TS431K.md`](docs/LIVE-DRY-RUN-TS431K.md).
- On 2026-11-06, TS-431K live validation also covered scheduled health reports, HTTPS webhook success/failure isolation, and Evidence Capsule v2: manifest hashes and sizes matched, duplicate directories failed closed, webhook payloads contained only allowlisted codes, and a 10,000-item scan exported no samples because coverage was partial/truncated and there were no IOC examples.
- GitHub Actions tests Python 3.8, 3.12, and 3.13: [CI workflow](https://github.com/popuchoco/qnap-nas-cli/actions/workflows/ci.yml).
- The Linux Python matrix is pinned to Ubuntu 22.04 because GitHub's Ubuntu 26 runner no longer provides Python 3.8. Windows Server 2022 also runs atomic report/evidence tests. This preserves compatibility with older NAS and administration environments; it is not a reduction in test coverage.
- A 2FA and read-only SSH live smoke test was completed on TS-431K / QTS 5.2.8 build 20251216. Reviewed system／volume／SMART, `mdstat`, and physical-disk topology fixtures were added. QTS reports the internal model as `TS-X41` on this device.
- Release `0.4.0` includes opt-in HTTPS webhooks, `qts report health` (external cron／systemd timer; no daemon), and atomic Evidence Capsules. These have been live-validated on TS-431K, with a Windows atomic-compatibility fix. The mutation gate remains closed; a second administrator account and a second hardware model are still unverified.

Maintainer: `popuchoco <p.choco@daum.net>`

## Features

- `setup`: Save HTTPS, account, and optional SSH host settings; passwords are not saved.
- `doctor`／`whoami`: Check local prerequisites and verify QTS login.
- `status`: Show model, firmware, CPU, memory, temperature, and uptime.
- `health`: Read-only aggregation of disks, volumes, known findings, and unknowns caused by missing data. `healthy`, `unhealthy`, and `indeterminate` are kept distinct; reports disclose the generic temperature thresholds in use.
- `report health`: Redact the same read-only health observation and write it to a new or empty local directory as timestamped JSON, a codes-only Markdown summary, and a SHA-256 manifest. Can be called by external cron or a systemd timer.
- `report plex2shell` (unreleased on `main`): Schedule Plex patch-posture bundles using the same atomic/redacted format, with optional operator-reported exposure／IOC fields. Probing for known process names requires explicit opt-in.
- `report legacy-ransomware` (unreleased on `main`): Schedule Qlocker／DeadBolt／QSnatch posture capsules. SSH collection failures are explicitly recorded as unknown／`collection_errors`, and subsequent probes stop.
- `storage`／`disks`／`volumes`: Combine volume, sysinfo bay, and `qsmart.cgi` SMART summaries. `--volume-index N` can be repeated, but no endpoint currently proves that every index has been checked.
- `network`: Show interfaces, IP addresses, link speeds, and DNS.
- `tailscale`: Run the fixed `tailscale status --json` command from a validated QPKG installation path.
- `raid`: Read and parse `/proc/mdstat`, reporting degraded state, member state, and recovery/resync progress. QNAP's 128-wide bitmap is conservatively reported with unknown semantics.
- `disk-topology`: Use `qcli_storage -d` to read physical bays, data/spare roles, capacity, and model.
- `smart-details DISK`: Read QNAP SMART attributes using a validated bay number. An empty response from firmware is explicitly reported as unavailable.
- `services`: Read Container Station／Tailscale QPKG metadata; `Status=complete` is not misrepresented as proof that a daemon is running normally.
- `security audit plex2shell` (unreleased on `main`): Compare Plex QPKG version with QNAP patch baselines. Optionally check three known IOCs using fixed process names; other indicators are operator-reported. This is not a full compromise scan and does not modify the NAS.
- `security audit legacy-ransomware` (unreleased on `main`): Compare fixed QPKG metadata with published HBS 3／Photo Station patch baselines and provide manually confirmed QSnatch security-control fields. Firmware baselines, defined freshness, scan completion, and infection status are never guessed. See [Legacy Ransomware and QSnatch Audit](docs/LEGACY-RANSOMWARE.md).
- `dump`: Export compatibility samples with hostname, serial number, IP, and DNS values redacted.
- `fixture validate`: Offline validation of dump parsing and unknown fields／status codes; does not connect to a NAS.
- `incident scan`: Bounded recursive scan of filenames in shared folders visible to File Station. Checks known Qlocker／DeadBolt indicators and aggregates health, RAID, and package observations. Reports identify `truncated`, `depth_limited`, and the reasons for truncation.
- Webhook notifications: Optionally send health issues, configured `indeterminate` results, and suspected incidents to an operator-configured HTTPS endpoint. Disabled by default; delivery failure does not affect observations. Payloads contain only redacted, allowlisted fields.
- `incident contain`: Generate a human-reviewed network-isolation／forensics checklist from a report; does not change the NAS firewall or stop processes.
- `incident evidence`: Use private staging and atomic directory publishing to save recursively redacted reports, a codes-only `summary.md`, and a format-v2 SHA-256 manifest. Up to 100 `--attach-candidate` paths can be supplied, but each must exactly match an indicator example in the report and all attachments are subject to the combined `--max-bytes` limit.
- `incident rescue`: Output offline-backup recovery steps; it can also stream report-listed suspicious files read-only to a new local case directory and calculate SHA-256 hashes. It does not decrypt, execute, or write back to the NAS.
- `repair plan`／`repair apply`: Fail-closed framework with confirmation codes, short-lived plans, device identity and prerequisite checks, before-state capture, and readback verification. There is no production QTS mutation adapter: CLI plans explicitly return `refused`, and `apply` does not modify the NAS.
- `mcp`: `main` provides twelve read-only stdio MCP tools. Plex／legacy audit tools are not included in the latest published release, `0.4.0`.
- All data commands support `--json`.

An Evidence Capsule is a limited local summary, not a complete forensic acquisition: it does not guarantee coverage of original NAS logs and does not contain disk images. Attachments are read-only sample exports; they are not written back, executed, or decrypted on the NAS. Samples exported by `rescue`／`--attach-candidate` always use safe names such as `samples/sample-NNN.bin`, not their original NAS paths. The original File Station path is retained in the manifest／receipt `source` field. Capsule output must target a new or empty directory; symlinks, non-empty directories, the filesystem root, the current working directory, and the home directory are rejected.

This release does not rebuild RAID, repair SMART, stop Container Station, restart Tailscale, suspend／kill malicious processes, change the QTS firewall, delete malicious files, or restore files directly on the NAS. The generic plan/apply execution engine can be tested with a test adapter, but a production adapter first requires hardware contract tests for a specified model／firmware, verified prerequisites and a second administration path, before/after readback, fail-stop behavior, and recovery procedures.

## Installation

Requires Python 3.8 or newer; no third-party packages are needed at runtime. PyPI publishes a universal `py3-none-any` wheel for Windows, macOS (Intel／Apple silicon), and Linux. Standalone `.exe`／`.dmg` packages are not currently provided. See the [installation guide](docs/INSTALL.md) for pipx, PowerShell, macOS, venv/pip, Git checkout, and offline-wheel instructions.

```bash
pipx install qnap-nas-cli
qts --help
qts --version
```

You can also install with pip in a virtual environment or run directly from a checkout. See the [installation guide](docs/INSTALL.md) for complete instructions:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install qnap-nas-cli

# Install for development from a checkout
git clone https://github.com/popuchoco/qnap-nas-cli.git
cd qnap-nas-cli
python -m pip install -e .

# Or run without installing
python -m qnap_nas_cli --help
```

## Quick start

Use a valid HTTPS certificate for QTS. `--insecure` is intended only for temporary testing on a trusted local network.

```bash
qts setup --origin https://192.0.2.10 --user ops \
  --ssh-host 192.0.2.10 --ssh-user ops \
  --ssh-identity-file ~/.ssh/qnap_ops

# Enter the password interactively; if 2FA is enabled, the CLI then prompts for TOTP
qts status
qts health
qts report health --directory qts-health-report
qts storage --json
qts storage --volume-index 1 --volume-index 2 --json
qts network
qts raid --json
qts disk-topology --json
qts smart-details 2 --json
qts services --json
qts security audit plex2shell --json
qts security audit plex2shell --exposure-during-vulnerable-version yes --current-exposure no --json
qts security audit plex2shell --ioc-malware-remover-detection yes --json
qts security audit plex2shell --check-known-process-iocs --json
qts security audit legacy-ransomware --json
qts security audit legacy-ransomware --qsnatch-control qts_latest=yes \
  --qsnatch-control malware_remover_updated_and_scan_run=yes --json
qts report legacy-ransomware --directory ./legacy-security-once --json

# Ransomware incident: bounded scan and atomic local Evidence Capsule
qts incident scan --max-items 10000 --evidence-dir case-2026-01 --json
qts incident contain case-2026-01/incident.json --json
qts incident rescue case-2026-01/incident.json --json
# Later, attach IOC examples listed exactly in the report; combined limit defaults to 100 MiB.
qts incident evidence case-2026-01/incident.json case-with-sample \
  --attach-candidate '/Public/!!!READ_ME.txt' --max-bytes 104857600
# Rescue also accepts only report-listed IOC examples and saves them as samples/sample-NNN.bin; it is not a NAS restore.
qts incident rescue case-2026-01/incident.json --candidate-path '/Public/!!!READ_ME.txt' --directory case-sample

# The general repair flow currently creates plans that are explicitly refused; it does not modify the NAS.
qts repair plan --action service-stop --output qts-repair-plan.json --json
qts repair apply qts-repair-plan.json --confirm '<plan_id>' --json

# Automation or MCP; do not put passwords in shell history.
QTS_PASSWORD='...' qts --json health
QTS_PASSWORD='...' qts mcp

# For accounts with 2FA: the code exists only in the current process environment.
QTS_PASSWORD='...' QTS_SECURITY_CODE='…' qts --json health

# Generate redacted compatibility data
qts dump qts-dump
# Optional: also collect redacted File Station data; review each dump manually before sharing.
qts dump --filestation qts-dump
qts fixture validate qts-dump --json
```

When stdin is not a terminal, the CLI can also read the password from its first line. Interactive terminals prompt for TOTP only when QTS reports that 2FA is required; non-interactive use and MCP must inject `QTS_SECURITY_CODE`. Passwords and verification codes are not accepted as command-line arguments and are not written to the config file. See the [credential-injection guide](docs/SECRETS.md) for automation and shell-history guidance.

Schedule `qts report health` with external cron or a systemd timer, and use a new output directory for each run. See [Scheduled Health Reports](docs/SCHEDULE.md) for examples and webhook scheduling policy.

## MCP

```json
{
  "mcpServers": {
    "qnap-nas": {
      "command": "qts",
      "args": ["mcp"],
      "env": {"QTS_PASSWORD": "injected by a secure secrets manager"}
    }
  }
}
```

Available tools:

- `qts_status`
- `qts_health`
- `qts_storage`
- `qts_network`
- `qts_tailscale`
- `qts_raid`
- `qts_smart_details`
- `qts_disk_topology`
- `qts_services`
- `qts_plex_security` (QPKG version posture plus optional operator-reported exposure; not an incident／compromise scan)
- [Plex2Shell audit scope, version rule, and operator response](docs/PLEX2SHELL.md)
- `qts_incident` (bounded filename IOC scan; assessment never reports `clean`)
- `qts_legacy_ransomware_security` (Qlocker／DeadBolt／QSnatch posture and manually confirmed QSnatch controls)

MCP is intentionally read-only. It does not expose a general-purpose shell or arbitrary QTS API calls.

## Health semantics

`health` does not equate “no issue found” with “proven healthy”:

- `status: healthy`／`healthy: true`: Required state is complete and no known issue was observed.
- `status: unhealthy`／`healthy: false`: A known issue exists, such as a degraded volume, explicit SMART warning, or excessive temperature.
- `status: indeterminate`／`healthy: null`: Data is missing, `vol_status=0` or a status code is unknown, or the parser did not find a required record.

An `indeterminate` result also includes `healthy_claim: not_permitted`. This is not a shortcut meaning “probably healthy”; it explicitly says there is insufficient evidence to claim healthy. Storage `limitations` list unverified volume coverage and SMART-depth constraints.

Known issues are reported in `findings`; missing evidence is reported in `unknowns`. They are not substitutes for one another. The original `status_code` is retained to help calibrate new firmware against real fixtures.

## Security advisory coverage

Read-only checks for older Qlocker, DeadBolt, and QSnatch threats, version baselines, limits on manual confirmation, and official references are documented in [Legacy Ransomware and QSnatch Audit](docs/LEGACY-RANSOMWARE.md). The program does not interpret a package version or a no-hit scan as “clean,” and does not automatically install updates, start a scan, or change NAS settings.

- [QNAP QSA-21-13: HBS 3 vulnerability advisory](https://www.qnap.com/en-as/security-advisory/qsa-21-13); [official Qlocker response guidance](https://www.qnap.com/static/landing/2021/qlocker/response/zh-hk/); [NTHU ESS Qlocker notice](https://ess.site.nthu.edu.tw/p/406-1351-205347,r1602.php?Lang=zh-tw).
- [QNAP QSA-22-24: DeadBolt／Photo Station advisory](https://www.qnap.com/zh-tw/security-advisory/qsa-22-24); [DeadBolt incident statement (2022)](https://www.qnap.com/zh-tw/security-news/2022/%E9%87%9D%E5%B0%8D-9-%E6%9C%88%E4%BB%BD-deadbolt-%E4%BA%8B%E4%BB%B6%E7%9A%84%E8%AA%AA%E6%98%8E).
- [QNAP NAS-201911-01: QSnatch advisory](https://www.qnap.com/zh-tw/security-advisory/nas-201911-01); [QNAP QSnatch follow-up (2020)](https://www.qnap.com/zh-tw/security-news/2020/%E5%9B%9E%E6%87%89-qsnatch-%E6%94%BB%E6%93%8A%E4%BA%8B%E4%BB%B6%E6%83%A1%E6%84%8F%E8%BB%9F%E9%AB%94%E7%84%A1%E8%AE%8A%E7%A8%AE%E5%8F%97%E5%BD%B1%E9%9F%BF%E7%94%A8%E6%88%B6%E6%95%B8%E6%8C%81%E7%BA%8C%E7%B8%AE%E6%B8%9B).
- [QNAP File Station API v5](https://download.qnap.com/dev/QNAP_QTS_File_Station_API_v5.pdf) (read-only shared-folder scan interface).

Volumes can be selected by repeating `--volume-index`; MCP `qts_storage`／`qts_health` also accept `volume_indices`. The default remains index 1. There is no hardware-verified index-discovery API, so coverage remains `unverified` even when multiple indices are queried. System 70°C and disk 55°C are generic defaults disclosed in reports, not safety limits calibrated for each model.

Volume queries currently use the fixed `func=extra_get&extra_vol_index=1` request and are still marked `source.coverage: unverified`. Disk summaries combine bay／temperature data from `manaRequest.cgi` with model, capacity, redacted serial, and top-level Health from `qsmart.cgi?func=all_hd_data`. On the TS-431K, there is not enough evidence to map `vol_status=0` to healthy, so the overall result remains `indeterminate`.

Note: top-level `Health=OK/Normal` from `qsmart.cgi` does not prove that every SMART attribute, historical I/O error, or QTS alert is normal. For example, QTS UI reported poor health for the physical HDD2 while the top-level field was `Normal`; the CLI does not use that field to override or dismiss a more specific warning.

## Webhook notifications

Webhooks are enabled only when `QTS_WEBHOOK_URL` is set. The URL is an operator-local secret, HTTPS is required, and default TLS certificate validation is used. Notifications are sent for `health`=`unhealthy` and `incident scan`=`suspected`; `health`=`indeterminate` can be enabled with `QTS_WEBHOOK_ON_INDETERMINATE`. Unreleased Plex／legacy reports have separate `QTS_WEBHOOK_ON_PLEX_INDETERMINATE` and `QTS_WEBHOOK_ON_LEGACY_RANSOMWARE_INDETERMINATE` controls to avoid repeated notifications for an old firmware posture that is always unknown.

Notifications include only model, firmware, build, and a limited findings／unknowns summary. Findings include only a code and optional severity; unknowns include only a code. Payloads do not include credentials, hostname, serial number, IP, share names, evidence paths, or free-text messages. Scheduled reports atomically publish the bundle first, then attempt the webhook. Delivery status appears only in the CLI receipt and is not written back to the observation bundle. Delivery uses a short timeout, follows no redirects, and does not retry; an error does not change the exit code of a successful observation. See the [credential-injection guide](docs/SECRETS.md) for environment variables and secret management. The mutation gate remains closed.

On TS-431K, `/sbin/get_hd_smartinfo -d 1..4` returned no data and `smartctl` was not installed. Therefore `smart-details` returns `data_status: unavailable_on_firmware` rather than inventing attributes. QNAP's `[128/3]` wide bitmap for `md9`／`md13` is not interpreted using the ordinary Linux md underscore rule, so `degraded` is `null`.

## Real dump and fixture workflow

```bash
# Connect to the NAS from a trusted administration computer and export redacted data
qts dump qts-dump-ts431k

# Offline-check XML parsing and list unknown states
qts fixture validate qts-dump-ts431k --json
```

Dump v2 saves `sysinfo.xml`, `storage.xml`, `smart.xml`, and a versioned manifest. Manually inspect the contents before submitting a fixture; passing validation means only that the structure can be parsed, not that the NAS is healthy. Reviewed real-device data is in `tests/fixtures/ts431k-qts-5.2.8-build-20251216`; handwritten XML is used only for edge cases.

## Incident／repair workflow (currently limited v1)

`qts incident scan` uses the QNAP File Station API `get_tree`／`get_list` for bounded, read-only inventory: at most 100,000 items and depth 12; the default is 10,000 items. It scans names in shared folders visible to the logged-in account only. It does not read file contents, inspect processes／behavior／system logs, or guarantee full filesystem coverage. `coverage.truncated`, `coverage.depth_limited`, and `coverage.truncation_reasons` explicitly describe gaps caused by item or depth limits; a no-hit result from a partial／truncated scan especially must not be interpreted as clean.

Known rules include `.deadbolt`, Qlocker's `!!!READ_ME.txt`, and low-confidence clusters of many `.7z` files. A `.7z` cluster may be a normal backup and does not alone raise the result to `suspected`; it must be considered alongside a ransom note, DeadBolt indicator, QTS alert, or other independent evidence. No hits always yield `indeterminate`, never `clean`; a hit means suspected, not confirmed. Official incident statements, advisories, and API specifications are listed below.

Response workflow:

1. **scan**: Save the bounded scan, health, available RAID／QPKG observations, and coverage gaps.
2. **contain**: Output manual steps. The checklist recommends restricting external and unnecessary client traffic at the router／switch while preserving a controlled management／forensics path. It does not automatically change the NAS firewall or stop processes.
3. **evidence**: Create a new local directory containing the JSON report, a codes-only `summary.md`, and a SHA-256 manifest. `rescue --candidate-path`／`--attach-candidate` can export only IOC examples listed in the report, using streaming and size limits, with a separate SHA-256; samples go to `samples/sample-NNN.bin` (`source` remains in the receipt). Files are not executed or sent back to the NAS.
4. **rescue**: Full data recovery still requires containment, trusted rebuild and patching, then restoration from offline／immutable backups to a new location, verification, and cutover. This CLI does not overwrite data on a possibly compromised NAS. If Qlocker activity may be ongoing, follow QNAP's incident guidance for the relevant family and firmware; use the corresponding official advisory when they differ.

### QNAP official incident and API references

- [Qlocker response guidance](https://www.qnap.com/static/landing/2021/qlocker/response/en/): Qlocker incident response information and official recommendations.
- [DeadBolt security advisory (QSA-22-02)](https://www.qnap.com/en-us/security-advisory/qsa-22-02): incident details, affected products, and response information.
- [QTS File Station HTTP API v5 (PDF)](https://download.qnap.com/dev/QNAP_QTS_File_Station_API_v5.pdf): API contract reference used by `incident scan`.

The code contract for general `repair plan/apply` is defined: plans expire after 15 minutes and have a hash `plan_id`; apply requires exact confirmation, matching device identity, verified prerequisites, a fresh before-state read before each step, and post-operation readback verification. It stops subsequent steps on failure. The CLI currently emits only `refused` plans because QNAP write APIs／SSH actions have not passed real-device tests. This is a safety framework, not a feature preview that can modify a NAS.

## Internal architecture

```text
CLI / JSON / MCP
       |
       +-- commands.py ------- read-only diagnostics and findings
       |       |
       |       +-- client.py -------- HTTPS + SID + QTS CGI
       |       +-- parsers.py ------- tolerant parsing across firmware differences
       |       +-- ssh_backend.py --- fixed command allowlist; no arbitrary shell API
       |
       +-- config.py --------- atomic config writes; no passwords stored
       +-- redaction.py ------ dump and support-data redaction
```

The web backend is suitable for general QTS data. The SSH backend is reserved for deeper diagnostics that the Web API cannot provide reliably and whose commands are on the allowlist. A future local backend will run the same allowlisted commands on the NAS rather than exposing arbitrary commands.

## Security model

- Remote connections require HTTPS; only `localhost`／`127.0.0.1` may use HTTP.
- TLS is verified by default; `--insecure` is never an implicit default.
- Passwords are not command-line arguments, are not stored in JSON config, and are not written to errors.
- SID is kept only in process memory; the program attempts to log out when a command ends.
- SSH uses `BatchMode=yes` and runs only the fixed in-program allowlist.
- SSH probes construct argv directly and do not use `/bin/sh -c`. SMART bay numbers are restricted to `1..64`; arbitrary package or command arguments are not accepted.
- `dump` redacts hostname, serial number, interface IP, netmask, MAC, and DNS by default.
- MCP exposes no general `api_call`, shell, delete, or repair tool.

See [SECURITY.md](SECURITY.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), and [docs/RESPONSE-WORKFLOWS.md](docs/RESPONSE-WORKFLOWS.md).

## Tests

```bash
python -m unittest discover -s tests -v
python -m compileall -q qnap_nas_cli
```

CI runs tests on Ubuntu 22.04 with Python 3.8, 3.12, and 3.13; full tests, universal-wheel build／installation, and `qts` CLI smoke tests also run on Windows Server 2022, macOS 15 Apple silicon, and Intel. Before a release, the same release wheel is installed on all three platforms. The Linux runner is pinned because Ubuntu 26 no longer has a Python 3.8 tool cache. Public CI live smoke tests never use real NAS credentials.

## Roadmap

1. **Completed:** Freeze parsing for system, disk, volume, and SMART summaries using real TS-431K／QTS 5.2.8 fixtures.
2. **Completed, with known unknowns:** Freeze RAID `/proc/mdstat`, physical disk topology, and Container Station／Tailscale QPKG metadata using real TS-431K SSH fixtures and live smoke tests. `smart-details` remains `unavailable_on_firmware` on this firmware (empty `get_hd_smartinfo`; no `smartctl`), so complete SMART attributes are not claimed. The meaning of QNAP's `md9`／`md13` 128-wide bitmap remains unknown.
3. After completing the read-only surface and dependency graph, select only one or two low-risk, reversible operations; require a plan, dry run, explicit confirmation, post-verification, and rescue steps for each.
4. Evaluate higher-risk operations only after verifying a second administrator account, SSH／local recovery paths, and loss-of-access procedures.
5. RAID rebuilds, SMART repair, disk writes, and broad firewall changes are not planned for early releases.
6. **Completed:** Webhook alerts, scheduled health reports, and Evidence Capsules (included in `0.4.0`).

## License and trademarks

This project is licensed under the [MIT License](LICENSE). Research sources and license records are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). This project is not affiliated with QNAP Systems, Inc. QNAP, QTS, QuTS hero, and product names are trademarks of their respective owners.
