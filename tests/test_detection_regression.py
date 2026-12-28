from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from dac_pipeline.evaluator import evaluate_event, evaluate_rule_against_fixtures

REPO_ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = REPO_ROOT / "detections" / "sigma"
FIXTURES_DIR = REPO_ROOT / "detections" / "tests" / "fixtures"
ALL_RULE_PATHS = sorted(RULES_DIR.rglob("*.yml"))


@pytest.mark.parametrize("rule_path", ALL_RULE_PATHS, ids=lambda p: p.stem)
def test_rule_regression_fixtures(rule_path: Path) -> None:
    result = evaluate_rule_against_fixtures(rule_path, FIXTURES_DIR)
    assert result.positive_total >= 2
    assert result.negative_total >= 2
    assert result.true_positives == result.positive_total, f"Missed TP: {result.failures}"
    assert result.false_negatives == 0, f"False negatives: {result.failures}"
    assert result.false_positives == 0, f"False positives: {result.failures}"
    assert result.passed is True


def _load_rule(relative: str) -> dict:
    return yaml.safe_load((RULES_DIR / relative).read_text(encoding="utf-8"))


def test_adversarial_powershell_flags() -> None:
    rule = _load_rule("windows/win_sysmon_encoded_powershell.yml")
    evasion_event = {
        "Image": "C:\\Program Files\\PowerShell\\7\\pwsh.exe",
        "OriginalFileName": "pwsh.dll",
        "CommandLine": "pwsh.exe -NoP -eNc UwB0AGEAcgB0AC0AUwBsAGUAZQBwACAANQA=",
    }
    near_miss_event = {
        "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "OriginalFileName": "PowerShell.EXE",
        "CommandLine": "powershell.exe -ErrorAction Stop -ExecutionPolicy Bypass -File C:\\Ops\\check.ps1",
    }
    assert evaluate_event(rule, evasion_event) is True
    assert evaluate_event(rule, near_miss_event) is False


def test_adversarial_lsass_spoofed_path_not_excluded() -> None:
    rule = _load_rule("windows/win_sysmon_lsass_memory_access.yml")
    spoofed = {
        "SourceImage": "C:\\Temp\\csrss.exe",
        "TargetImage": "C:\\Windows\\System32\\lsass.exe",
        "GrantedAccess": "0x1010",
    }
    legit = {
        "SourceImage": "C:\\Windows\\System32\\csrss.exe",
        "TargetImage": "C:\\Windows\\System32\\lsass.exe",
        "GrantedAccess": "0x1010",
    }
    assert evaluate_event(rule, spoofed) is True
    assert evaluate_event(rule, legit) is False


def test_adversarial_schtasks_maintenance_bypass_blocked() -> None:
    rule = _load_rule("windows/win_sysmon_schtasks_persistence.yml")
    bypass = {
        "Image": "C:\\Windows\\System32\\schtasks.exe",
        "OriginalFileName": "schtasks.exe",
        "CommandLine": (
            'schtasks /create /tn "FakeMaint" /tr '
            '"powershell.exe -File C:\\Users\\Public\\p.ps1 C:\\Windows\\System32\\cleanmgr.exe" /sc daily'
        ),
    }
    assert evaluate_event(rule, bypass) is True


def test_adversarial_crontab_list_is_not_persistence() -> None:
    rule = _load_rule("linux/lnx_auditd_cron_persistence.yml")
    assert evaluate_event(rule, {"exe": "/usr/bin/crontab", "proctitle": "crontab -l", "name": ""}) is False
    assert (
        evaluate_event(
            rule,
            {"exe": "/usr/bin/crontab", "proctitle": "crontab /tmp/persist.cron", "name": ""},
        )
        is True
    )


def test_adversarial_xdp_ecs_nested_and_flat_lookup() -> None:
    rule = _load_rule("network/net_xdp_l2_guard_ddos_autoban.yml")
    flat_event = {
        "event.action": "xdp_drop",
        "xdp.event_type": "AUTO_BAN",
        "xdp.pps_estimate": 1500,
    }
    below_threshold = {
        "event": {"action": "xdp_drop"},
        "xdp": {"event_type": "AUTO_BAN", "pps_estimate": 999},
    }
    assert evaluate_event(rule, flat_event) is True
    assert evaluate_event(rule, below_threshold) is False
