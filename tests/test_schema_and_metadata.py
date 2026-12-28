from __future__ import annotations

from pathlib import Path

import yaml

from dac_pipeline.schema_validator import (
    load_telemetry_schema,
    validate_rule_file,
    validate_ruleset,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = REPO_ROOT / "detections" / "sigma"
SCHEMA_PATH = REPO_ROOT / "detections" / "schemas" / "telemetry_schema.yaml"


def test_all_rules_pass_metadata_and_schema_validation() -> None:
    reports = validate_ruleset(RULES_DIR, SCHEMA_PATH)
    assert len(reports) == 9
    for report in reports:
        assert report.valid, f"{report.rule_path} failed: {report.issues}"
        assert report.issues == []
        assert report.logsource_key is not None

    rule_ids = {report.rule_id for report in reports}
    assert len(rule_ids) == 9


def test_schema_drift_rejects_unknown_field(tmp_path: Path) -> None:
    schema = load_telemetry_schema(SCHEMA_PATH)
    drifted_rule = {
        "title": "Schema Drift Test Rule",
        "id": "11111111-2222-4333-8444-555555555555",
        "status": "experimental",
        "description": "Synthetic rule containing an unmapped field to verify CI drift gate.",
        "author": "Test Suite",
        "date": "2026-12-28",
        "tags": ["attack.impact", "attack.t1498"],
        "logsource": {"category": "network_connection", "product": "xdp_l2_guard"},
        "detection": {
            "selection": {
                "event.action": "xdp_drop",
                "NonExistentEcsField": "boom",
            },
            "condition": "selection",
        },
        "falsepositives": ["None in synthetic unit test"],
        "level": "low",
    }
    rule_path = tmp_path / "drifted.yml"
    rule_path.write_text(yaml.safe_dump(drifted_rule), encoding="utf-8")

    report = validate_rule_file(rule_path, schema)
    assert not report.valid
    drift_issues = [i for i in report.issues if i.code == "SCHEMA_DRIFT"]
    assert len(drift_issues) == 1
    assert drift_issues[0].field == "NonExistentEcsField"


def test_metadata_validation_rejects_missing_mitre_and_invalid_uuid(tmp_path: Path) -> None:
    schema = load_telemetry_schema(SCHEMA_PATH)
    bad_rule = {
        "title": "Bad Metadata Rule",
        "id": "not-a-uuid",
        "status": "test",
        "description": "Synthetic rule with invalid UUID and missing MITRE ATT&CK tag.",
        "author": "Test Suite",
        "date": "2026-12-28",
        "tags": ["custom.internal"],
        "logsource": {"category": "process_access", "product": "windows"},
        "detection": {
            "selection": {"TargetImage|endswith": "\\lsass.exe"},
            "condition": "selection",
        },
        "falsepositives": ["Synthetic"],
        "level": "medium",
    }
    rule_path = tmp_path / "bad_meta.yml"
    rule_path.write_text(yaml.safe_dump(bad_rule), encoding="utf-8")

    report = validate_rule_file(rule_path, schema)
    assert not report.valid
    codes = {i.code for i in report.issues}
    assert "INVALID_UUID" in codes
    assert "MISSING_MITRE_TAG" in codes
