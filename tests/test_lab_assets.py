from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def _load_replay_module():
    replay_path = REPO_ROOT / "lab" / "replay_logs.py"
    spec = importlib.util.spec_from_file_location("replay_logs", replay_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_sysmon_config_xml_is_valid_and_complete() -> None:
    tree = ET.parse(REPO_ROOT / "lab" / "sysmon-config.xml")
    root = tree.getroot()
    assert root.tag == "Sysmon"
    assert root.attrib.get("schemaversion") == "4.90"
    xml_text = (REPO_ROOT / "lab" / "sysmon-config.xml").read_text(encoding="utf-8")
    for expected in ("ProcessCreate", "NetworkConnect", "ProcessAccess", "FileCreate", "RegistryEvent"):
        assert expected in xml_text


def test_docker_compose_binds_host_ports_to_localhost() -> None:
    compose = yaml.safe_load((REPO_ROOT / "lab" / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]
    assert {"opensearch", "opensearch-dashboards", "triage-bot"}.issubset(services.keys())
    for name, cfg in services.items():
        for mapping in cfg.get("ports", []):
            assert str(mapping).startswith("127.0.0.1:"), (
                f"Service '{name}' exposes non-localhost port mapping: {mapping}"
            )


def test_triage_dockerfile_uses_non_root_user_and_healthcheck() -> None:
    dockerfile = (REPO_ROOT / "lab" / "Dockerfile.triage").read_text(encoding="utf-8")
    assert "USER socbot" in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert 'ENTRYPOINT ["dac-pipeline"]' in dockerfile


def test_auditd_and_suricata_rules_sanity() -> None:
    auditd_text = (REPO_ROOT / "lab" / "auditd-soc.rules").read_text(encoding="utf-8")
    assert "/etc/sudoers" in auditd_text
    assert "/etc/crontab" in auditd_text
    assert "execve" in auditd_text

    suricata_path = REPO_ROOT / "lab" / "suricata" / "soc_lab.rules"
    suricata_lines = [
        line.strip()
        for line in suricata_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert len(suricata_lines) == 3
    sids: list[str] = []
    for line in suricata_lines:
        assert line.startswith("alert ")
        assert "msg:" in line
        assert "rev:" in line
        match = re.search(r"sid:(\d+);", line)
        assert match is not None
        sids.append(match.group(1))
    assert len(set(sids)) == 3
    assert set(sids) == {"9100001", "9100002", "9100003"}


def test_replay_logs_builds_expected_bulk_ndjson_and_dry_runs() -> None:
    replay = _load_replay_module()
    payload, counts = replay.build_bulk_payload(REPO_ROOT / "detections" / "tests" / "fixtures")
    assert set(counts.keys()) == {
        "soc-win-sysmon",
        "soc-win-security",
        "soc-linux-auditd",
        "soc-xdp-ecs",
    }
    assert sum(counts.values()) == 51
    assert "threat_intel" not in payload
    assert payload.endswith("\n")

    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "lab" / "replay_logs.py"), "--dry-run"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "Prepared 51 document(s) across 4 index(es):" in proc.stdout


def test_github_actions_workflow_is_valid_and_least_privilege() -> None:
    wf_path = REPO_ROOT / ".github" / "workflows" / "detection-ci.yml"
    wf = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
    assert wf["permissions"]["contents"] == "read"
    assert "detection-ci" in wf["jobs"]


def test_markdown_relative_links_resolve() -> None:
    doc_files = [
        REPO_ROOT / "README.md",
        REPO_ROOT / "docs" / "detection-lifecycle.md",
        REPO_ROOT / "docs" / "false-positive-tuning.md",
    ]
    missing: list[str] = []
    for md_file in doc_files:
        content = md_file.read_text(encoding="utf-8")
        for target in MD_LINK_RE.findall(content):
            if target.startswith(("http://", "https://", "#", "mailto:")):
                continue
            rel_path = target.split("#", 1)[0]
            if not rel_path:
                continue
            resolved = (md_file.parent / rel_path).resolve()
            if not resolved.exists():
                missing.append(f"{md_file.relative_to(REPO_ROOT)} -> {target}")
    assert not missing, f"Broken relative Markdown links: {missing}"
