from __future__ import annotations

from pathlib import Path

from dac_pipeline.sigma_compiler import compile_ruleset

REPO_ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = REPO_ROOT / "detections" / "sigma"
SCHEMA_PATH = REPO_ROOT / "detections" / "schemas" / "telemetry_schema.yaml"


def test_all_rules_compile_via_pysigma_lucene(tmp_path: Path) -> None:
    out_dir = tmp_path / "compiled"
    compiled = compile_ruleset(RULES_DIR, schema_path=SCHEMA_PATH, output_dir=out_dir)
    assert len(compiled) == 9

    for item in compiled:
        assert item.lucene_query.strip() != ""
        assert item.mitre_tags
        qs = item.opensearch_dsl["query"]["query_string"]
        assert qs["query"] == item.lucene_query
        assert qs["analyze_wildcard"] is True

    written_files = list(out_dir.glob("*.json"))
    assert len(written_files) == 9


def test_xdp_l2_guard_rule_compiles_with_ecs_threshold() -> None:
    compiled = compile_ruleset(RULES_DIR, schema_path=SCHEMA_PATH)
    xdp_rule = next(c for c in compiled if Path(c.rule_path).stem == "net_xdp_l2_guard_ddos_autoban")
    assert xdp_rule.logsource_key == "network/xdp_l2_guard"
    assert "T1498" in xdp_rule.mitre_tags
    assert "event.action:xdp_drop" in xdp_rule.lucene_query
    assert "xdp.event_type:AUTO_BAN" in xdp_rule.lucene_query
    assert "xdp.pps_estimate:>=1000" in xdp_rule.lucene_query
