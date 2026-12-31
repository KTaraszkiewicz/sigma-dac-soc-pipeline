"""Replay anonymized Detection-as-Code JSON fixtures into OpenSearch Bulk API."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_FIXTURES_DIR = Path("detections/tests/fixtures")
DEFAULT_OPENSEARCH_URL = "http://127.0.0.1:9200"
MAX_BULK_RESPONSE_BYTES = 2_097_152


def index_for_rule_stem(rule_stem: str) -> str:
    """Route telemetry documents to the matching OpenSearch index name."""
    if rule_stem.startswith("win_sysmon_"):
        return "soc-win-sysmon"
    if rule_stem.startswith("win_security_"):
        return "soc-win-security"
    if rule_stem.startswith("lnx_auditd_"):
        return "soc-linux-auditd"
    if rule_stem.startswith("net_xdp_"):
        return "soc-xdp-ecs"
    return "soc-telemetry-misc"


def build_bulk_payload(fixtures_dir: Path) -> tuple[str, dict[str, int]]:
    """Build an OpenSearch _bulk NDJSON payload and per-index document counts."""
    lines: list[str] = []
    counts: dict[str, int] = {}
    fallback_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    for rule_dir in sorted(p for p in fixtures_dir.iterdir() if p.is_dir()):
        if rule_dir.name == "threat_intel":
            continue
        index_name = index_for_rule_stem(rule_dir.name)
        for label in ("positive", "negative"):
            fixture_file = rule_dir / f"{label}.json"
            if not fixture_file.exists():
                continue
            events = json.loads(fixture_file.read_text(encoding="utf-8"))
            for event in events:
                doc = dict(event)
                doc.setdefault("@timestamp", fallback_ts)
                doc["dac_lab"] = {
                    "rule_stem": rule_dir.name,
                    "fixture_label": label,
                }
                lines.append(json.dumps({"index": {"_index": index_name}}))
                lines.append(json.dumps(doc))
                counts[index_name] = counts.get(index_name, 0) + 1

    payload = "\n".join(lines) + ("\n" if lines else "")
    return payload, counts


def push_bulk_payload(opensearch_url: str, payload: str, timeout: float = 15.0) -> dict:
    """POST an NDJSON payload to OpenSearch /_bulk endpoint."""
    parsed = urllib.parse.urlparse(opensearch_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"Unsupported OpenSearch URL (expected http/https): {opensearch_url}")
    endpoint = f"{opensearch_url.rstrip('/')}/_bulk"
    req = urllib.request.Request(
        endpoint,
        data=payload.encode("utf-8"),
        headers={"Content-Type": "application/x-ndjson"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(MAX_BULK_RESPONSE_BYTES + 1)
        if len(raw) > MAX_BULK_RESPONSE_BYTES:
            raise ValueError("OpenSearch bulk response exceeded safety size limit.")
        return json.loads(raw.decode("utf-8"))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="replay_logs",
        description="Replay anonymized TP/FP telemetry fixtures into OpenSearch.",
    )
    parser.add_argument("--fixtures-dir", default=str(DEFAULT_FIXTURES_DIR))
    parser.add_argument("--opensearch-url", default=DEFAULT_OPENSEARCH_URL)
    parser.add_argument("--dry-run", action="store_true", help="Validate and summarize NDJSON only.")
    parser.add_argument("--dump-ndjson", default=None, help="Optional file path to save generated NDJSON.")
    parser.add_argument("--timeout", type=float, default=15.0)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    fixtures_dir = Path(args.fixtures_dir)
    payload, counts = build_bulk_payload(fixtures_dir)
    total = sum(counts.values())

    if args.dump_ndjson:
        out_path = Path(args.dump_ndjson)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")

    print(f"Prepared {total} document(s) across {len(counts)} index(es):")
    for index_name, count in sorted(counts.items()):
        print(f"  - {index_name}: {count}")

    if args.dry_run:
        print("Dry run complete (no network requests sent).")
        return 0

    try:
        result = push_bulk_payload(args.opensearch_url, payload, timeout=args.timeout)
    except urllib.error.URLError as exc:
        print(f"Failed to reach OpenSearch at {args.opensearch_url}: {exc}", file=sys.stderr)
        return 1

    if result.get("errors"):
        print("OpenSearch bulk ingest reported item errors.", file=sys.stderr)
        return 1

    print(f"Ingested {total} document(s) into {args.opensearch_url}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
