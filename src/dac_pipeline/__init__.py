"""Detection-as-Code pipeline package."""

from dac_pipeline.models import (
    AlertEvent,
    CompiledRule,
    ExtractedIOC,
    FixtureEvalResult,
    IncidentCard,
    RuleValidationIssue,
    RuleValidationReport,
    ThreatIntelEnrichment,
)

__version__ = "0.1.0"

__all__ = [
    "AlertEvent",
    "CompiledRule",
    "ExtractedIOC",
    "FixtureEvalResult",
    "IncidentCard",
    "RuleValidationIssue",
    "RuleValidationReport",
    "ThreatIntelEnrichment",
    "__version__",
]
