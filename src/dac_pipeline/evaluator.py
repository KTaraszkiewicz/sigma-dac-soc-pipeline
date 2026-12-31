"""Deterministic local Sigma rule evaluator for TP/FP regression testing."""

from __future__ import annotations

import fnmatch
import json
import math
import re
from pathlib import Path
from typing import Any

import yaml

from dac_pipeline.models import FixtureEvalResult

_MISSING = object()
_TOKEN_RE = re.compile(
    r"""
    (?P<LPAREN>\()
    | (?P<RPAREN>\))
    | (?P<QUANT>\b(?:1|all)\s+of\s+(?:them|[A-Za-z_][A-Za-z0-9_*]*))
    | (?P<AND>\band\b)
    | (?P<OR>\bor\b)
    | (?P<NOT>\bnot\b)
    | (?P<IDENT>[A-Za-z_][A-Za-z0-9_-]*)
    | (?P<WS>\s+)
    """,
    re.IGNORECASE | re.VERBOSE,
)


def _lookup_field(event: dict[str, Any], field_path: str) -> Any:
    """Resolve exact flat keys or nested dot-path keys (e.g., ECS xdp.pps_estimate)."""
    if field_path in event:
        return event[field_path]

    current: Any = event
    for segment in field_path.split("."):
        if isinstance(current, dict) and segment in current:
            current = current[segment]
        else:
            return _MISSING
    return current


def _base64offset_variants(value: str) -> list[str]:
    """Delegate Sigma base64offset expansion directly to pySigma's official modifier."""
    from sigma.modifiers import SigmaBase64OffsetModifier
    from sigma.types import SigmaString

    expansion = SigmaBase64OffsetModifier(None, [], None).modify(SigmaString(value))
    return [str(item) for item in expansion.values if str(item)]


def _match_wildcard(actual: str, pattern: str, case_sensitive: bool) -> bool:
    if not case_sensitive:
        actual = actual.lower()
        pattern = pattern.lower()
    # Translate Sigma wildcards (* and ?) literally, escaping regex metacharacters
    # including '[' and ']' which fnmatch would otherwise treat as character classes.
    parts = re.split(r"([*?])", pattern)
    regex = "^" + "".join(
        ".*" if part == "*" else "." if part == "?" else re.escape(part) for part in parts
    ) + "$"
    return re.match(regex, actual, re.DOTALL) is not None


def _match_single_value(actual: Any, expected: Any, modifiers: set[str]) -> bool:
    if expected is None:
        return actual is None or actual is _MISSING
    if actual is _MISSING or actual is None:
        return False

    numeric_ops = {"gte", "gt", "lte", "lt"}
    if modifiers & numeric_ops:
        if isinstance(actual, bool) or isinstance(expected, bool):
            return False
        try:
            a_num = float(actual)
            e_num = float(expected)
        except (TypeError, ValueError):
            return False
        if not (math.isfinite(a_num) and math.isfinite(e_num)):
            return False
        if "gte" in modifiers and not (a_num >= e_num):
            return False
        if "gt" in modifiers and not (a_num > e_num):
            return False
        if "lte" in modifiers and not (a_num <= e_num):
            return False
        if "lt" in modifiers and not (a_num < e_num):
            return False
        return True

    if isinstance(actual, list):
        return any(_match_single_value(elem, expected, modifiers) for elem in actual)

    if isinstance(expected, (int, float)) and not isinstance(expected, bool):
        if isinstance(actual, bool):
            return False
        try:
            a_num = float(actual)
            e_num = float(expected)
            return math.isfinite(a_num) and math.isfinite(e_num) and a_num == e_num
        except (TypeError, ValueError):
            return False

    actual_str = str(actual)
    expected_str = str(expected)
    case_sensitive = "cased" in modifiers

    if "re" in modifiers:
        flags = 0 if case_sensitive else re.IGNORECASE
        try:
            return re.search(expected_str, actual_str, flags) is not None
        except re.error as exc:
            raise ValueError(f"Invalid regular expression {expected_str!r}: {exc}") from exc

    if "base64offset" in modifiers:
        return any(variant in actual_str for variant in _base64offset_variants(expected_str))

    cmp_actual = actual_str if case_sensitive else actual_str.lower()
    cmp_expected = expected_str if case_sensitive else expected_str.lower()

    if "contains" in modifiers:
        return cmp_expected in cmp_actual
    if "startswith" in modifiers:
        return cmp_actual.startswith(cmp_expected)
    if "endswith" in modifiers:
        return cmp_actual.endswith(cmp_expected)

    if "*" in expected_str or "?" in expected_str:
        return _match_wildcard(actual_str, expected_str, case_sensitive)

    return cmp_actual == cmp_expected


def _match_field_condition(event: dict[str, Any], raw_key: str, expected: Any) -> bool:
    parts = [p.strip().lower() for p in raw_key.split("|")]
    field_name = raw_key.split("|", 1)[0].strip()
    modifiers = set(parts[1:])
    actual = _lookup_field(event, field_name)

    if isinstance(expected, list):
        if not expected:
            return False
        if "all" in modifiers:
            return all(_match_single_value(actual, val, modifiers) for val in expected)
        return any(_match_single_value(actual, val, modifiers) for val in expected)

    return _match_single_value(actual, expected, modifiers)


def _match_selection(event: dict[str, Any], definition: Any) -> bool:
    if isinstance(definition, dict):
        return all(_match_field_condition(event, k, v) for k, v in definition.items())
    if isinstance(definition, list):
        return any(_match_selection(event, item) for item in definition)
    raise ValueError(f"Unsupported selection definition: {definition!r}")


class _ConditionParser:
    """Recursive-descent parser/evaluator for Sigma condition expressions."""

    def __init__(self, tokens: list[tuple[str, str]], results: dict[str, bool]) -> None:
        self.tokens = tokens
        self.results = results
        self.pos = 0

    def _peek(self) -> tuple[str, str] | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _consume(self, expected_kind: str | None = None) -> tuple[str, str]:
        tok = self._peek()
        if tok is None:
            raise ValueError("Unexpected end of condition expression.")
        if expected_kind is not None and tok[0] != expected_kind:
            raise ValueError(f"Expected {expected_kind}, got {tok}.")
        self.pos += 1
        return tok

    def parse(self) -> bool:
        value = self._parse_or()
        if self._peek() is not None:
            raise ValueError(f"Unexpected trailing token in condition: {self._peek()}")
        return value

    def _parse_or(self) -> bool:
        left = self._parse_and()
        while (tok := self._peek()) is not None and tok[0] == "OR":
            self._consume("OR")
            right = self._parse_and()
            left = left or right
        return left

    def _parse_and(self) -> bool:
        left = self._parse_not()
        while (tok := self._peek()) is not None and tok[0] == "AND":
            self._consume("AND")
            right = self._parse_not()
            left = left and right
        return left

    def _parse_not(self) -> bool:
        if (tok := self._peek()) is not None and tok[0] == "NOT":
            self._consume("NOT")
            return not self._parse_not()
        return self._parse_primary()

    def _parse_primary(self) -> bool:
        tok = self._peek()
        if tok is None:
            raise ValueError("Expected expression operand.")
        kind, value = tok
        if kind == "LPAREN":
            self._consume("LPAREN")
            inner = self._parse_or()
            self._consume("RPAREN")
            return inner
        if kind == "QUANT":
            self._consume("QUANT")
            parts = value.split()
            quantifier, target = parts[0].lower(), parts[2]
            if target.lower() == "them":
                matched = [res for name, res in self.results.items() if not name.lower().startswith("filter")]
            else:
                matched = [res for name, res in self.results.items() if fnmatch.fnmatchcase(name, target)]
            if not matched:
                raise ValueError(f"Condition quantifier '{value}' matched no selections.")
            return any(matched) if quantifier == "1" else all(matched)
        if kind == "IDENT":
            self._consume("IDENT")
            if value not in self.results:
                raise ValueError(f"Unknown selection identifier '{value}' in condition.")
            return self.results[value]
        raise ValueError(f"Unexpected token in condition: {tok}")


def _tokenize_condition(expression: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(expression):
        match = _TOKEN_RE.match(expression, pos)
        if match is None:
            raise ValueError(f"Invalid syntax in condition near: {expression[pos:]!r}")
        kind = match.lastgroup
        if kind and kind != "WS":
            tokens.append((kind, match.group(kind)))
        pos = match.end()
    return tokens


def evaluate_event(rule: dict[str, Any], event: dict[str, Any]) -> bool:
    """Evaluate a parsed Sigma rule mapping against a single JSON event."""
    detection = rule.get("detection", {})
    condition = detection.get("condition")
    if not condition:
        raise ValueError("Sigma rule detection must include a string or list 'condition'.")

    selection_results: dict[str, bool] = {}
    for name, definition in detection.items():
        if name in {"condition", "timeframe"}:
            continue
        selection_results[name] = _match_selection(event, definition)

    if isinstance(condition, list):
        return any(
            _ConditionParser(_tokenize_condition(cond_expr), selection_results).parse()
            for cond_expr in condition
            if isinstance(cond_expr, str) and cond_expr.strip()
        )
    if not isinstance(condition, str) or not condition.strip():
        raise ValueError("Sigma rule detection must include a string or list 'condition'.")

    tokens = _tokenize_condition(condition)
    return _ConditionParser(tokens, selection_results).parse()


def evaluate_rule_against_fixtures(rule_path: Path, fixtures_dir: Path) -> FixtureEvalResult:
    """Evaluate a Sigma YAML rule against positive.json and negative.json fixtures."""
    rule = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
    rule_fixture_dir = fixtures_dir / rule_path.stem
    pos_path = rule_fixture_dir / "positive.json"
    neg_path = rule_fixture_dir / "negative.json"

    if not pos_path.exists() or not neg_path.exists():
        raise FileNotFoundError(
            f"Missing fixture pair for '{rule_path.stem}' under {rule_fixture_dir}"
        )

    positive_events = json.loads(pos_path.read_text(encoding="utf-8"))
    negative_events = json.loads(neg_path.read_text(encoding="utf-8"))

    tp = 0
    fn = 0
    tn = 0
    fp = 0
    failures: list[str] = []

    for idx, event in enumerate(positive_events):
        if evaluate_event(rule, event):
            tp += 1
        else:
            fn += 1
            failures.append(f"FN [{rule_path.stem}] positive[{idx}] did not match.")

    for idx, event in enumerate(negative_events):
        if evaluate_event(rule, event):
            fp += 1
            failures.append(f"FP [{rule_path.stem}] negative[{idx}] unexpectedly matched.")
        else:
            tn += 1

    return FixtureEvalResult(
        rule_id=str(rule["id"]),
        rule_title=str(rule["title"]),
        rule_path=rule_path.as_posix(),
        positive_total=len(positive_events),
        true_positives=tp,
        false_negatives=fn,
        negative_total=len(negative_events),
        true_negatives=tn,
        false_positives=fp,
        passed=(fn == 0 and fp == 0),
        failures=failures,
    )


def evaluate_ruleset(rules_dir: Path, fixtures_dir: Path) -> list[FixtureEvalResult]:
    """Run TP/FP regression evaluation for every Sigma YAML rule in rules_dir."""
    rule_files = sorted(rules_dir.rglob("*.yml")) + sorted(rules_dir.rglob("*.yaml"))
    return [evaluate_rule_against_fixtures(path, fixtures_dir) for path in rule_files]
