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


SeverityLevel = Literal["informational", "low", "medium", "high", "critical"]
VerdictType = Literal["malicious", "suspicious", "clean", "unknown", "private"]
PriorityLevel = Literal["P1-CRITICAL", "P2-HIGH", "P3-MEDIUM", "P4-LOW"]


class ExtractedIOC(BaseModel):
    ioc_type: Literal["ipv4", "sha256", "domain", "url"]
    value: str
    is_private: bool = False
    source_field: str


class ThreatIntelEnrichment(BaseModel):
    ioc_type: str
    ioc_value: str
    verdict: VerdictType
    provider: str
    malicious_count: int = 0
    suspicious_count: int = 0
    harmless_count: int = 0
    undetected_count: int = 0
    total_engines: int = 0
    tags: list[str] = Field(default_factory=list)
    report_url: str | None = None
    cached: bool = False
    observed_at: str


class AlertEvent(BaseModel):
    rule_id: str | None = None
    rule_title: str
    level: SeverityLevel = "medium"
    mitre_tags: list[str] = Field(default_factory=list)
    logsource_key: str | None = None
    event: dict[str, Any]


class IncidentCard(BaseModel):
    incident_id: str
    generated_at: str
    rule_id: str | None = None
    rule_title: str
    base_severity: SeverityLevel
    composite_score: int
    priority: PriorityLevel
    score_breakdown: dict[str, int] = Field(default_factory=dict)
    mitre_techniques: list[str] = Field(default_factory=list)
    extracted_iocs: list[ExtractedIOC] = Field(default_factory=list)
    enrichments: list[ThreatIntelEnrichment] = Field(default_factory=list)
    containment_playbook: list[str] = Field(default_factory=list)
    raw_event: dict[str, Any]
