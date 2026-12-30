"""Command-line interface for the Sigma Detection-as-Code pipeline."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from dac_pipeline.evaluator import evaluate_ruleset
from dac_pipeline.schema_validator import validate_ruleset
from dac_pipeline.sigma_compiler import compile_ruleset
from dac_pipeline.ti_cache import ThreatIntelCache
from dac_pipeline.triage_bot import (
    OfflineFixtureProvider,
    ThreatIntelProvider,
    VirusTotalProvider,
    create_webhook_server,
    render_incident_markdown,
    triage_events,
)

DEFAULT_RULES_DIR = Path("detections/sigma")
DEFAULT_SCHEMA_PATH = Path("detections/schemas/telemetry_schema.yaml")
DEFAULT_FIXTURES_DIR = Path("detections/tests/fixtures")
DEFAULT_TI_FIXTURES_PATH = Path("detections/tests/fixtures/threat_intel/ti_fixtures.json")


def _cmd_validate(args: argparse.Namespace) -> int:
    reports = validate_ruleset(Path(args.rules_dir), Path(args.schema))
    if not reports:
        print("No Sigma rules found.", file=sys.stderr)
        return 1

    failed = 0
    for report in reports:
        status = "PASS" if report.valid else "FAIL"
        logsource = report.logsource_key or "unknown"
        print(f"[{status}] {Path(report.rule_path).name} ({logsource})")
        for issue in report.issues:
            print(f"       - {issue.code}: {issue.message}")
        if not report.valid:
            failed += 1

    print(f"\nValidated {len(reports)} rule(s): {len(reports) - failed} passed, {failed} failed.")
    return 1 if failed else 0


def _cmd_compile(args: argparse.Namespace) -> int:
    output_dir = Path(args.output_dir) if args.output_dir else None
    compiled = compile_ruleset(
        rules_dir=Path(args.rules_dir),
        schema_path=Path(args.schema),
        output_dir=output_dir,
    )
    if not compiled:
        print("No Sigma rules found to compile.", file=sys.stderr)
        return 1

    for item in compiled:
        mitre = ",".join(item.mitre_tags) if item.mitre_tags else "-"
        preview = item.lucene_query if len(item.lucene_query) <= 88 else f"{item.lucene_query[:85]}..."
        print(f"[OK] {Path(item.rule_path).name} [{item.level} | {mitre}] -> {preview}")

    if output_dir is not None:
        print(f"\nWrote {len(compiled)} compiled rule bundle(s) to {output_dir.as_posix()}.")
    else:
        print(f"\nCompiled {len(compiled)} rule(s) via pySigma LuceneBackend.")
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    results = evaluate_ruleset(Path(args.rules_dir), Path(args.fixtures_dir))
    if not results:
        print("No Sigma rules found to evaluate.", file=sys.stderr)
        return 1

    failed = 0
    total_tp = 0
    total_tn = 0
    for res in results:
        status = "PASS" if res.passed else "FAIL"
        print(
            f"[{status}] {Path(res.rule_path).name} | "
            f"TP={res.true_positives}/{res.positive_total} FN={res.false_negatives} "
            f"TN={res.true_negatives}/{res.negative_total} FP={res.false_positives}"
        )
        for failure in res.failures:
            print(f"       - {failure}")
        total_tp += res.true_positives
        total_tn += res.true_negatives
        if not res.passed:
            failed += 1

    print(
        f"\nEvaluated {len(results)} rule(s): {total_tp} TP, {total_tn} TN, "
        f"{failed} failing rule(s)."
    )
    return 1 if failed else 0


def _build_ti_provider(
    live_ti: bool,
    ti_fixtures: Path,
    cache: ThreatIntelCache,
) -> ThreatIntelProvider:
    if live_ti:
        return VirusTotalProvider(cache=cache)
    return OfflineFixtureProvider(fixtures_path=ti_fixtures, cache=cache)


def _cmd_triage(args: argparse.Namespace) -> int:
    input_path = Path(args.input)
    payload = json.loads(input_path.read_text(encoding="utf-8"))
    cache_target = args.cache_db if args.cache_db else ":memory:"

    with ThreatIntelCache(cache_target) as cache:
        provider = _build_ti_provider(
            live_ti=bool(args.live_ti),
            ti_fixtures=Path(args.ti_fixtures),
            cache=cache,
        )
        cards = triage_events(payload, provider=provider, rules_dir=Path(args.rules_dir))

    if args.format == "json":
        output_text = json.dumps([card.model_dump() for card in cards], indent=2)
    else:
        output_text = "\n---\n\n".join(render_incident_markdown(card) for card in cards)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(output_text, encoding="utf-8")
        print(f"Wrote {len(cards)} incident card(s) to {out_path.as_posix()}.")
    else:
        print(output_text)
    return 0


def _cmd_serve_webhook(args: argparse.Namespace) -> int:
    cache_target = args.cache_db if args.cache_db else ":memory:"
    output_dir = Path(args.output_dir) if args.output_dir else None

    with ThreatIntelCache(cache_target) as cache:
        provider = _build_ti_provider(
            live_ti=bool(args.live_ti),
            ti_fixtures=Path(args.ti_fixtures),
            cache=cache,
        )
        server = create_webhook_server(
            host=args.host,
            port=int(args.port),
            provider=provider,
            rules_dir=Path(args.rules_dir),
            output_dir=output_dir,
        )
        print(f"SOAR webhook listening on http://{args.host}:{args.port}/webhook/alert")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nShutting down webhook server.")
        finally:
            server.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dac-pipeline",
        description="Sigma Detection-as-Code validation, compilation, and regression CLI.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_validate = subparsers.add_parser("validate", help="Validate Sigma metadata and schema drift.")
    p_validate.add_argument("--rules-dir", default=str(DEFAULT_RULES_DIR))
    p_validate.add_argument("--schema", default=str(DEFAULT_SCHEMA_PATH))
    p_validate.set_defaults(func=_cmd_validate)

    p_compile = subparsers.add_parser("compile", help="Compile Sigma rules to OpenSearch Lucene/DSL.")
    p_compile.add_argument("--rules-dir", default=str(DEFAULT_RULES_DIR))
    p_compile.add_argument("--schema", default=str(DEFAULT_SCHEMA_PATH))
    p_compile.add_argument("--output-dir", default=None)
    p_compile.set_defaults(func=_cmd_compile)

    p_eval = subparsers.add_parser("eval", help="Evaluate Sigma rules against TP/FP JSON fixtures.")
    p_eval.add_argument("--rules-dir", default=str(DEFAULT_RULES_DIR))
    p_eval.add_argument("--fixtures-dir", default=str(DEFAULT_FIXTURES_DIR))
    p_eval.set_defaults(func=_cmd_eval)

    p_triage = subparsers.add_parser("triage", help="Enrich alerts and render Incident Triage Cards.")
    p_triage.add_argument("--input", required=True, help="Path to alert or telemetry JSON file.")
    p_triage.add_argument("--rules-dir", default=str(DEFAULT_RULES_DIR))
    p_triage.add_argument("--ti-fixtures", default=str(DEFAULT_TI_FIXTURES_PATH))
    p_triage.add_argument("--cache-db", default=None, help="Optional SQLite TTL cache path.")
    p_triage.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p_triage.add_argument("--output", default=None, help="Optional output file path.")
    ti_mode = p_triage.add_mutually_exclusive_group()
    ti_mode.add_argument("--offline", action="store_true", default=True)
    ti_mode.add_argument("--live-ti", action="store_true", default=False)
    p_triage.set_defaults(func=_cmd_triage)

    p_hook = subparsers.add_parser(
        "serve-webhook",
        help="Run local HTTP webhook server for OpenSearch Alerting.",
    )
    p_hook.add_argument("--host", default="127.0.0.1")
    p_hook.add_argument("--port", type=int, default=8080)
    p_hook.add_argument("--rules-dir", default=str(DEFAULT_RULES_DIR))
    p_hook.add_argument("--ti-fixtures", default=str(DEFAULT_TI_FIXTURES_PATH))
    p_hook.add_argument("--cache-db", default=None)
    p_hook.add_argument("--output-dir", default=None)
    hook_mode = p_hook.add_mutually_exclusive_group()
    hook_mode.add_argument("--offline", action="store_true", default=True)
    hook_mode.add_argument("--live-ti", action="store_true", default=False)
    p_hook.set_defaults(func=_cmd_serve_webhook)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
