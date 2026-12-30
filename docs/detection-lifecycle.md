# Detection Lifecycle & CI Governance

This document describes how a detection rule moves from an analyst hypothesis to a tested, OpenSearch-ready query bundle and automated SOAR enrichment card.

## Pipeline Stages

```mermaid
flowchart TD
    A["1. Author Sigma Rule (.yml) + TP/FP Fixtures"] --> B["2. Pull Request Triggers GitHub Actions"]
    B --> C["3. Metadata & Schema Drift Gate (dac-pipeline validate)"]
    C --> D["4. pySigma LuceneBackend Compilation (dac-pipeline compile)"]
    D --> E["5. Regression Evaluation: 100% TP / 0% FP (dac-pipeline eval)"]
    E --> F["6. SOAR Smoke Test & Replay Dry-Run"]
    F --> G["7. Upload Compiled OpenSearch DSL Artifacts"]
```

## 1. Authoring & Schema Discipline

Every rule under `detections/sigma/` must declare:

- A unique canonical UUID v4 `id` (prevents silent overwrites in SIEM rule stores).
- Valid SigmaHQ `status` (`experimental`, `test`, `stable`) and `level`.
- At least one MITRE ATT&CK technique tag (`attack.tXXXX` or `attack.tXXXX.YYY`).
- A non-empty `falsepositives` section documenting expected benign triggers.

Before a rule is compiled, [schema_validator.py](../src/dac_pipeline/schema_validator.py) extracts every referenced field name (stripping Sigma modifiers such as `|contains|all`, `|re`, `|endswith`, `|gte`) and verifies it against [telemetry_schema.yaml](../detections/schemas/telemetry_schema.yaml). Any unknown field fails CI with `SCHEMA_DRIFT`.

## 2. Compilation via `pySigma`

[sigma_compiler.py](../src/dac_pipeline/sigma_compiler.py) parses each rule with `SigmaRule.from_yaml` and compiles it through `sigma.backends.elasticsearch.LuceneBackend` wrapped in an OpenSearch `query_string` DSL payload (`analyze_wildcard: true`). Compiled JSON bundles are saved to `build/compiled/` and uploaded as CI workflow artifacts for deployment.

## 3. Paired TP/FP Regression Fixtures

Each rule requires a paired directory under `detections/tests/fixtures/<rule_stem>/`:

- `positive.json`: At least two realistic malicious events, ideally including an evasion variant (mixed case, alternate flag abbreviation, or non-default binary path).
- `negative.json`: At least two realistic benign or near-miss events designed to verify exclusions do not create alert fatigue.

CI enforces `false_negatives == 0` and `false_positives == 0` on every pull request.

## 4. SOAR Alert Enrichment & Feedback Loop

Triggered events flow into [triage_bot.py](../src/dac_pipeline/triage_bot.py) either via CLI (`dac-pipeline triage`) or the localhost webhook endpoint (`POST /webhook/alert`). Enrichments pass through the thread-safe SQLite TTL cache ([ti_cache.py](../src/dac_pipeline/ti_cache.py)) before reaching VirusTotal API v3, keeping internal RFC1918/loopback addresses strictly private while generating prioritized **Incident Triage Cards** with technique-specific containment playbooks.

## 5. CI Security Hygiene

The workflow [.github/workflows/detection-ci.yml](../.github/workflows/detection-ci.yml) runs with minimal `permissions: contents: read`, executes offline with zero secrets required, and runs `ruff check src tests lab`, `dac-pipeline validate`, `dac-pipeline compile`, `dac-pipeline eval`, `dac-pipeline triage --offline`, `python lab/replay_logs.py --dry-run`, and `pytest -v`.
