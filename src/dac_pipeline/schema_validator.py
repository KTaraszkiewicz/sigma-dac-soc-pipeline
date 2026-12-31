"""SigmaHQ metadata and telemetry schema-drift validator."""

from __future__ import annotations

import re
import uuid
from pathlib import Path
from typing import Any

import yaml

from dac_pipeline.models import RuleValidationIssue, RuleValidationReport

REQUIRED_METADATA_FIELDS = (
    "title",
    "id",
    "status",
    "description",
    "author",
    "date",
    "logsource",
    "detection",
    "level",
    "tags",
    "falsepositives",
)
VALID_LEVELS = frozenset({"informational", "low", "medium", "high", "critical"})
VALID_STATUSES = frozenset({"experimental", "test", "stable"})
MITRE_TECHNIQUE_RE = re.compile(r"^attack\.t\d{4}(?:\.\d{3})?$", re.IGNORECASE)


def load_telemetry_schema(schema_path: Path) -> dict[str, Any]:
    """Load the authoritative telemetry schema YAML document."""
    raw = yaml.safe_load(schema_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or "logsources" not in raw:
        raise ValueError(f"Invalid telemetry schema file: {schema_path}")
    return raw


def resolve_logsource_key(logsource: dict[str, Any], schema: dict[str, Any]) -> str | None:
    """Map a Sigma rule's logsource block to its schema key."""
    product = logsource.get("product")
    category = logsource.get("category")
    service = logsource.get("service")

    best_key: str | None = None
    best_score = -1

    for key, spec in schema.get("logsources", {}).items():
        if not isinstance(spec, dict):
            continue
        if spec.get("product") != product:
            continue
        spec_cat = spec.get("category")
        spec_svc = spec.get("service")
        if spec_cat is not None and spec_cat != category:
            continue
        if spec_svc is not None and spec_svc != service:
            continue

        score = 1
        if spec_cat is not None and spec_cat == category:
            score += 2
        if spec_svc is not None and spec_svc == service:
            score += 2
        if score > best_score:
            best_score = score
            best_key = key

    return best_key


def _extract_detection_fields(detection: dict[str, Any]) -> list[str]:
    """Collect field names referenced in all detection selections/filters."""
    fields: list[str] = []

    def _visit(node: Any) -> None:
        if isinstance(node, dict):
            for raw_key in node:
                if not isinstance(raw_key, str):
                    continue
                field_name = raw_key.split("|", 1)[0].strip()
                if field_name:
                    fields.append(field_name)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, dict):
                    _visit(item)

    for block_name, block_value in detection.items():
        if block_name in {"condition", "timeframe"}:
            continue
        _visit(block_value)

    return fields


def _is_valid_uuid_v4(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        return False
    return parsed.version == 4 and str(parsed) == value.lower()


def validate_rule_dict(
    rule: dict[str, Any],
    rule_path: Path,
    schema: dict[str, Any],
    seen_ids: dict[str, str] | None = None,
) -> RuleValidationReport:
    """Validate a parsed Sigma rule dictionary for metadata hygiene and schema drift."""
    issues: list[RuleValidationIssue] = []
    path_str = rule_path.as_posix()

    if not isinstance(rule, dict):
        issues.append(
            RuleValidationIssue(
                rule_path=path_str,
                code="INVALID_YAML_OBJECT",
                message="Sigma rule file must deserialize to a YAML mapping.",
            )
        )
        return RuleValidationReport(rule_path=path_str, valid=False, issues=issues)

    rule_id = rule.get("id") if isinstance(rule.get("id"), str) else None
    rule_title = rule.get("title") if isinstance(rule.get("title"), str) else None

    for req_field in REQUIRED_METADATA_FIELDS:
        if req_field not in rule or rule[req_field] is None or rule[req_field] == "":
            issues.append(
                RuleValidationIssue(
                    rule_path=path_str,
                    code="MISSING_METADATA",
                    message=f"Required metadata field '{req_field}' is missing or empty.",
                    field=req_field,
                )
            )

    if rule_id is not None:
        if not _is_valid_uuid_v4(rule_id):
            issues.append(
                RuleValidationIssue(
                    rule_path=path_str,
                    code="INVALID_UUID",
                    message=f"Rule id '{rule_id}' is not a valid canonical UUID v4.",
                    field="id",
                )
            )
        elif seen_ids is not None:
            previous_path = seen_ids.get(rule_id.lower())
            if previous_path is not None and previous_path != path_str:
                issues.append(
                    RuleValidationIssue(
                        rule_path=path_str,
                        code="DUPLICATE_UUID",
                        message=f"Duplicate rule id '{rule_id}' already used by {previous_path}.",
                        field="id",
                    )
                )
            else:
                seen_ids[rule_id.lower()] = path_str

    level = rule.get("level")
    if not isinstance(level, str) or level.lower() not in VALID_LEVELS:
        issues.append(
            RuleValidationIssue(
                rule_path=path_str,
                code="INVALID_LEVEL",
                message=f"Invalid level {level!r}. Expected one of {sorted(VALID_LEVELS)}.",
                field="level",
            )
        )

    status = rule.get("status")
    if not isinstance(status, str) or status.lower() not in VALID_STATUSES:
        issues.append(
            RuleValidationIssue(
                rule_path=path_str,
                code="INVALID_STATUS",
                message=f"Invalid status {status!r}. Expected one of {sorted(VALID_STATUSES)}.",
                field="status",
            )
        )

    tags = rule.get("tags")
    if isinstance(tags, list):
        has_mitre = any(isinstance(t, str) and MITRE_TECHNIQUE_RE.match(t.strip()) for t in tags)
        if not has_mitre:
            issues.append(
                RuleValidationIssue(
                    rule_path=path_str,
                    code="MISSING_MITRE_TAG",
                    message=(
                        "Rule must include at least one MITRE ATT&CK technique tag "
                        "(e.g., attack.t1003.001)."
                    ),
                    field="tags",
                )
            )
    elif tags is not None:
        issues.append(
            RuleValidationIssue(
                rule_path=path_str,
                code="INVALID_TAGS",
                message="Field 'tags' must be a YAML list.",
                field="tags",
            )
        )

    falsepositives = rule.get("falsepositives")
    if not isinstance(falsepositives, list) or not any(
        isinstance(item, str) and item.strip() for item in falsepositives
    ):
        issues.append(
            RuleValidationIssue(
                rule_path=path_str,
                code="EMPTY_FALSEPOSITIVES",
                message=(
                    "Field 'falsepositives' must be a non-empty list of strings "
                    "documenting expected benign triggers."
                ),
                field="falsepositives",
            )
        )

    logsource_key: str | None = None
    logsource = rule.get("logsource")
    if isinstance(logsource, dict):
        logsource_key = resolve_logsource_key(logsource, schema)
        if logsource_key is None:
            issues.append(
                RuleValidationIssue(
                    rule_path=path_str,
                    code="UNKNOWN_LOGSOURCE",
                    message=f"Logsource {logsource!r} does not match any entry in telemetry schema.",
                    field="logsource",
                )
            )

    detection = rule.get("detection")
    if isinstance(detection, dict):
        if "condition" not in detection or not detection["condition"]:
            issues.append(
                RuleValidationIssue(
                    rule_path=path_str,
                    code="MISSING_CONDITION",
                    message="Detection block must contain a non-empty 'condition' expression.",
                    field="detection.condition",
                )
            )
        if logsource_key is not None:
            allowed_fields = set(schema["logsources"][logsource_key].get("allowed_fields", {}).keys())
            for field_name in _extract_detection_fields(detection):
                if field_name not in allowed_fields:
                    issues.append(
                        RuleValidationIssue(
                            rule_path=path_str,
                            code="SCHEMA_DRIFT",
                            message=(
                                f"Field '{field_name}' is not defined in telemetry schema "
                                f"for logsource '{logsource_key}'."
                            ),
                            field=field_name,
                        )
                    )
    elif detection is not None:
        issues.append(
            RuleValidationIssue(
                rule_path=path_str,
                code="INVALID_DETECTION",
                message="Field 'detection' must be a YAML mapping.",
                field="detection",
            )
        )

    has_errors = any(issue.severity == "error" for issue in issues)
    return RuleValidationReport(
        rule_id=rule_id,
        rule_title=rule_title,
        rule_path=path_str,
        logsource_key=logsource_key,
        valid=not has_errors,
        issues=issues,
    )


def validate_rule_file(
    rule_path: Path,
    schema: dict[str, Any],
    seen_ids: dict[str, str] | None = None,
) -> RuleValidationReport:
    """Load and validate a single Sigma YAML rule file."""
    try:
        parsed = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        return RuleValidationReport(
            rule_path=rule_path.as_posix(),
            valid=False,
            issues=[
                RuleValidationIssue(
                    rule_path=rule_path.as_posix(),
                    code="YAML_PARSE_ERROR",
                    message=str(exc),
                )
            ],
        )
    return validate_rule_dict(parsed, rule_path, schema, seen_ids=seen_ids)


def validate_ruleset(rules_dir: Path, schema_path: Path) -> list[RuleValidationReport]:
    """Validate all Sigma YAML rules under rules_dir against schema_path."""
    schema = load_telemetry_schema(schema_path)
    seen_ids: dict[str, str] = {}
    rule_files = sorted(rules_dir.rglob("*.yml")) + sorted(rules_dir.rglob("*.yaml"))
    return [validate_rule_file(path, schema, seen_ids=seen_ids) for path in rule_files]
