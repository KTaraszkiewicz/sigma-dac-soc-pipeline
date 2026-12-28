"""Pydantic data contracts for validation, compilation, and regression evaluation."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class RuleValidationIssue(BaseModel):
    rule_path: str
    severity: Literal["error", "warning"] = "error"
    code: str
    message: str
    field: str | None = None


class RuleValidationReport(BaseModel):
    rule_id: str | None = None
    rule_title: str | None = None
    rule_path: str
    logsource_key: str | None = None
    valid: bool
    issues: list[RuleValidationIssue] = Field(default_factory=list)


class CompiledRule(BaseModel):
    rule_id: str
    rule_title: str
    rule_path: str
    logsource_key: str | None = None
    level: str
    mitre_tags: list[str] = Field(default_factory=list)
    lucene_query: str
    opensearch_dsl: dict[str, Any]


class FixtureEvalResult(BaseModel):
    rule_id: str
    rule_title: str
    rule_path: str
    positive_total: int
    true_positives: int
    false_negatives: int
    negative_total: int
    true_negatives: int
    false_positives: int
    passed: bool
    failures: list[str] = Field(default_factory=list)
