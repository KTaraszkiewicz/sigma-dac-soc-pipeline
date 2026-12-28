"""Compile Sigma YAML rules into OpenSearch Lucene queries and Query DSL JSON."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from sigma.backends.elasticsearch import LuceneBackend
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule

from dac_pipeline.models import CompiledRule
from dac_pipeline.schema_validator import load_telemetry_schema, resolve_logsource_key

MITRE_TAG_RE = re.compile(r"^attack\.t\d{4}(?:\.\d{3})?$", re.IGNORECASE)


def build_processing_pipeline() -> ProcessingPipeline:
    """Return a canonical pass-through processing pipeline preserving schema field names."""
    return ProcessingPipeline(
        name="sigma-dac-soc-canonical",
        priority=10,
        items=[],
    )


def _extract_mitre_tags(rule: SigmaRule) -> list[str]:
    result: list[str] = []
    for tag in rule.tags:
        tag_str = str(tag)
        if MITRE_TAG_RE.match(tag_str):
            result.append(tag_str.split(".", 1)[1].upper())
    return result


def build_opensearch_dsl(lucene_query: str) -> dict[str, Any]:
    """Wrap a compiled Lucene query string in OpenSearch Query DSL JSON."""
    return {
        "query": {
            "query_string": {
                "query": lucene_query,
                "analyze_wildcard": True,
            }
        }
    }


def compile_rule_file(
    rule_path: Path,
    backend: LuceneBackend | None = None,
    schema: dict[str, Any] | None = None,
) -> CompiledRule:
    """Parse and compile a single Sigma YAML rule via pySigma."""
    active_backend = backend or LuceneBackend(processing_pipeline=build_processing_pipeline())
    raw_yaml = rule_path.read_text(encoding="utf-8")
    sigma_rule = SigmaRule.from_yaml(raw_yaml)
    queries = active_backend.convert_rule(sigma_rule)
    if not queries:
        raise ValueError(f"pySigma produced no queries for {rule_path}")

    lucene_query = str(queries[0])
    logsource_key: str | None = None
    if schema is not None:
        logsource_dict = {
            "product": sigma_rule.logsource.product,
            "category": sigma_rule.logsource.category,
            "service": sigma_rule.logsource.service,
        }
        logsource_key = resolve_logsource_key(logsource_dict, schema)

    return CompiledRule(
        rule_id=str(sigma_rule.id),
        rule_title=sigma_rule.title,
        rule_path=rule_path.as_posix(),
        logsource_key=logsource_key,
        level=sigma_rule.level.name.lower() if sigma_rule.level else "medium",
        mitre_tags=_extract_mitre_tags(sigma_rule),
        lucene_query=lucene_query,
        opensearch_dsl=build_opensearch_dsl(lucene_query),
    )


def compile_ruleset(
    rules_dir: Path,
    schema_path: Path | None = None,
    output_dir: Path | None = None,
) -> list[CompiledRule]:
    """Compile all Sigma YAML rules in rules_dir and optionally write JSON artifacts."""
    schema = load_telemetry_schema(schema_path) if schema_path and schema_path.exists() else None
    backend = LuceneBackend(processing_pipeline=build_processing_pipeline())
    rule_files = sorted(rules_dir.rglob("*.yml")) + sorted(rules_dir.rglob("*.yaml"))

    compiled: list[CompiledRule] = []
    for path in rule_files:
        item = compile_rule_file(path, backend=backend, schema=schema)
        compiled.append(item)
        if output_dir is not None:
            output_dir.mkdir(parents=True, exist_ok=True)
            out_file = output_dir / f"{path.stem}.json"
            out_file.write_text(json.dumps(item.model_dump(), indent=2), encoding="utf-8")

    return compiled
