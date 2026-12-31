# sigma-dac-soc-pipeline

[![Detection-as-Code CI](https://github.com/KTaraszkiewicz/sigma-dac-soc-pipeline/actions/workflows/detection-ci.yml/badge.svg)](https://github.com/KTaraszkiewicz/sigma-dac-soc-pipeline/actions/workflows/detection-ci.yml)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-9%20Techniques-red.svg)](https://attack.mitre.org/)
[![Engine](https://img.shields.io/badge/Compiler-pySigma%20%2B%20OpenSearch-blue.svg)](https://github.com/SigmaHQ/pySigma)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

End-to-end **Detection-as-Code (DaC) & Automated SOC Telemetry Pipeline** demonstrating how production Blue Team engineering treats detection rules like tested software rather than ad-hoc SIEM queries.

Every pull request validates SigmaHQ metadata, enforces a strict **telemetry schema drift gate** against Sysmon, Windows Security, Linux `auditd`, and **ECS 8.11.0 (`XDP-L2-Guard-v2`)**, compiles rules via real **pySigma (`LuceneBackend`)** into OpenSearch Query DSL, runs **True-Positive vs False-Positive regression tests**, and feeds triggered alerts into a hardened **SOAR Triage Bot** with **SQLite TTL Threat Intel caching** and **VirusTotal API v3** integration.

---

## Architecture

```mermaid
flowchart LR
    TEL["Telemetry Sources (Sysmon / WinSec / Auditd / XDP-L2-Guard-v2)"] --> OS["OpenSearch 2.18 Lab"]
    PR["Sigma Rule PR (.yml)"] --> CI["GitHub Actions CI"]
    CI --> VAL["Schema Drift Gate (telemetry_schema.yaml)"]
    VAL --> COMP["pySigma LuceneBackend (OpenSearch DSL)"]
    COMP --> EVAL["TP/FP Regression Evaluator (51 fixtures)"]
    EVAL --> OS
    OS --> HOOK["SOAR Webhook (127.0.0.1:8080)"]
    HOOK --> TI["Threat Intel Provider (Offline / VirusTotal v3 + SQLite TTL)"]
    TI --> CARD["Incident Triage Card (Markdown + JSON + MITRE Playbook)"]
```

---

## MITRE ATT&CK Coverage Matrix

| Platform / Logsource | Tactic | Technique | Sigma Rule | TP / FP Fixtures | Severity |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `windows/process_access` | Credential Access | `T1003.001` | [win_sysmon_lsass_memory_access.yml](detections/sigma/windows/win_sysmon_lsass_memory_access.yml) | [fixtures](detections/tests/fixtures/win_sysmon_lsass_memory_access/) | `critical` |
| `windows/process_creation` | Execution | `T1059.001` | [win_sysmon_encoded_powershell.yml](detections/sigma/windows/win_sysmon_encoded_powershell.yml) | [fixtures](detections/tests/fixtures/win_sysmon_encoded_powershell/) | `high` |
| `windows/process_creation` | Persistence | `T1053.005` | [win_sysmon_schtasks_persistence.yml](detections/sigma/windows/win_sysmon_schtasks_persistence.yml) | [fixtures](detections/tests/fixtures/win_sysmon_schtasks_persistence/) | `high` |
| `windows/security` | Lateral Movement | `T1021.002` | [win_security_admin_share_lateral.yml](detections/sigma/windows/win_security_admin_share_lateral.yml) | [fixtures](detections/tests/fixtures/win_security_admin_share_lateral/) | `high` |
| `windows/process_creation` | Defense Evasion | `T1070.001` | [win_sysmon_eventlog_clearing.yml](detections/sigma/windows/win_sysmon_eventlog_clearing.yml) | [fixtures](detections/tests/fixtures/win_sysmon_eventlog_clearing/) | `high` |
| `linux/auditd` | Persistence | `T1053.003` | [lnx_auditd_cron_persistence.yml](detections/sigma/linux/lnx_auditd_cron_persistence.yml) | [fixtures](detections/tests/fixtures/lnx_auditd_cron_persistence/) | `high` |
| `linux/auditd` | Privilege Escalation | `T1548.003` | [lnx_auditd_sudoers_tampering.yml](detections/sigma/linux/lnx_auditd_sudoers_tampering.yml) | [fixtures](detections/tests/fixtures/lnx_auditd_sudoers_tampering/) | `critical` |
| `linux/auditd` | Execution | `T1059.004` | [lnx_auditd_reverse_shell.yml](detections/sigma/linux/lnx_auditd_reverse_shell.yml) | [fixtures](detections/tests/fixtures/lnx_auditd_reverse_shell/) | `critical` |
| `network/xdp_l2_guard` | Impact | `T1498` | [net_xdp_l2_guard_ddos_autoban.yml](detections/sigma/network/net_xdp_l2_guard_ddos_autoban.yml) | [fixtures](detections/tests/fixtures/net_xdp_l2_guard_ddos_autoban/) | `high` |

---

## Cross-Project Integration: `XDP-L2-Guard-v2` to SOC Triage

This pipeline consumes native **ECS 8.11.0** telemetry emitted by [XDP-L2-Guard-v2](https://github.com/KTaraszkiewicz/XDP-L2-Guard-v2) (`event.action: "xdp_drop"`, `xdp.event_type: "AUTO_BAN"`, `xdp.pps_estimate >= 1000`, `threat.technique.id: "T1498"`):

1. Kernel XDP auto-mitigation emits an ECS 8.11.0 alert JSON document.
2. `net_xdp_l2_guard_ddos_autoban.yml` filters out manual blocks and sub-threshold bursts (`< 1000 PPS`).
3. `triage_bot.py` extracts IOCs, classifies internal RFC1918 addresses (`10.0.0.10`) as `private` so they are never leaked externally, enriches RFC 5737 test flooder IPs (`203.0.113.45`), and escalates the alert to **`P1-CRITICAL` (95/100)** with a `T1498` containment playbook.

---

## Quickstart

### 1. Local Offline DaC Pipeline (No Docker or API Keys Required)

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"

ruff check src tests lab
dac-pipeline validate
dac-pipeline compile --output-dir build/compiled
dac-pipeline eval
dac-pipeline triage --input detections/tests/fixtures/net_xdp_l2_guard_ddos_autoban/positive.json --offline
python lab/replay_logs.py --dry-run
pytest -v
```

### 2. Live VirusTotal API v3 Enrichment (Optional)

Offline CI uses deterministic snapshots (including a real VirusTotal lookup for the benign EICAR test hash). To query live VirusTotal API v3 with persistent SQLite TTL caching:

```bash
export VT_API_KEY="your-community-api-key"
dac-pipeline triage \
  --input detections/tests/fixtures/win_sysmon_encoded_powershell/positive.json \
  --live-ti \
  --cache-db build/ti_cache.db \
  --format json
```

### 3. Reproducible OpenSearch SOC Lab (Optional Docker Compose)

All published host ports bind strictly to `127.0.0.1`:

```bash
docker compose -f lab/docker-compose.yml up -d
# Demonstrates bulk telemetry ingestion into OpenSearch indices
python lab/replay_logs.py --opensearch-url http://127.0.0.1:9200

# Optional: include the non-root SOAR triage webhook container
docker compose -f lab/docker-compose.yml --profile soar up -d
# Test webhook triage directly (OpenSearch Alerting monitors are configured separately in Dashboards)
curl -X POST http://127.0.0.1:8080/webhook/alert \
  -H "Content-Type: application/json" \
  -d @detections/tests/fixtures/net_xdp_l2_guard_ddos_autoban/positive.json
```

---

## Repository Structure

```text
sigma-dac-soc-pipeline/
├── .github/workflows/detection-ci.yml      # Full DaC CI gate + artifact upload
├── detections/
│   ├── schemas/telemetry_schema.yaml       # Authoritative 5-source schema drift contract
│   ├── sigma/                              # 9 Sigma rules (windows, linux, network)
│   └── tests/fixtures/                     # Paired TP/FP fixtures + offline TI snapshot
├── docs/
│   ├── detection-lifecycle.md              # PR governance & CI pipeline walkthrough
│   └── false-positive-tuning.md            # Concrete FP tuning & evasion case studies
├── lab/
│   ├── docker-compose.yml                  # OpenSearch 2.18 + Dashboards + optional SOAR bot
│   ├── Dockerfile.triage                   # Hardened non-root webhook container image
│   ├── sysmon-config.xml                   # Sysmon 4.90 XML targeting EID 1, 3, 10, 11, 13
│   ├── auditd-soc.rules                    # Linux auditd rules for sudoers, cron, execve
│   ├── suricata/soc_lab.rules              # Complementary Suricata 7 IDS rules (SID 9100001+)
│   └── replay_logs.py                      # OpenSearch _bulk NDJSON generator & replayer
├── src/dac_pipeline/
│   ├── models.py                           # Pydantic v2 contracts
│   ├── schema_validator.py                 # Metadata hygiene & schema drift enforcement
│   ├── sigma_compiler.py                   # pySigma LuceneBackend -> OpenSearch DSL
│   ├── evaluator.py                        # Deterministic local TP/FP evaluator
│   ├── ti_cache.py                         # Thread-safe SQLite TTL Threat Intel cache
│   ├── triage_bot.py                       # IOC extractor, TI providers, playbooks, webhook
│   └── cli.py                              # validate / compile / eval / triage / serve-webhook
└── tests/                                  # Pytest suite covering rules, compiler, SOAR, lab
```

---

## Documentation

- [Detection Lifecycle & CI Governance](docs/detection-lifecycle.md)
- [False Positive Tuning Case Studies](docs/false-positive-tuning.md)

---

## Limitations & Engineering Trade-offs

- **Local evaluator vs OpenSearch Lucene analyzers:** `evaluator.py` executes deterministic Python matching over JSON fixtures for fast CI feedback. Production OpenSearch indices apply field analyzers (`text` vs `keyword`) that can change tokenization or case behavior—index templates should be aligned with compiled `query_string` output before production rollout.
- **Lab-only OpenSearch security posture:** `lab/docker-compose.yml` sets `DISABLE_SECURITY_PLUGIN=true` solely for reproducible localhost testing and binds every port to `127.0.0.1`. Production deployments must enable TLS, RBAC, and authenticated alerting webhooks.
- **Threat Intel rate limits:** Public VirusTotal Community API enforces `4 req/min` and `500 req/day`. The SQLite TTL cache dramatically cuts duplicate lookups during alert bursts, and internal RFC1918/loopback/CGNAT addresses are never sent externally.
- **Synthetic documentation telemetry:** Fixtures rely on RFC 5737 documentation IPs (`203.0.113.0/24`, `198.51.100.0/24`) and public safe test hashes (EICAR).

## License

Released under the [MIT License](LICENSE).
