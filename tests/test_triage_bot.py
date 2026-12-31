from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

from dac_pipeline.models import ExtractedIOC, ThreatIntelEnrichment
from dac_pipeline.ti_cache import ThreatIntelCache
from dac_pipeline.triage_bot import (
    MAX_BODY_BYTES,
    OfflineFixtureProvider,
    VirusTotalProvider,
    create_webhook_server,
    extract_iocs,
    is_internal_ipv4,
    render_incident_markdown,
    triage_events,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = REPO_ROOT / "detections" / "sigma"
TI_FIXTURES = REPO_ROOT / "detections" / "tests" / "fixtures" / "threat_intel" / "ti_fixtures.json"
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


def test_extract_iocs_handles_nested_ecs_hashes_and_ignores_filenames() -> None:
    event = {
        "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "CommandLine": (
            "powershell.exe -File C:\\Users\\Public\\sync.ps1 "
            "http://203.0.113.10/payload.hta https://cdn-telemetry.example.invalid/beacon"
        ),
        "Hashes": f"SHA256={EICAR_SHA256.upper()}",
        "source": {"ip": "203.0.113.45"},
        "destination": {"ip": "10.0.0.10"},
    }
    iocs = extract_iocs(event)
    by_type = {(i.ioc_type, i.value): i for i in iocs}

    assert ("sha256", EICAR_SHA256) in by_type
    assert ("ipv4", "203.0.113.45") in by_type
    assert by_type[("ipv4", "203.0.113.45")].is_private is False
    assert ("ipv4", "10.0.0.10") in by_type
    assert by_type[("ipv4", "10.0.0.10")].is_private is True
    assert ("domain", "cdn-telemetry.example.invalid") in by_type
    assert ("domain", "powershell.exe") not in by_type
    assert ("domain", "sync.ps1") not in by_type
    assert ("domain", "payload.hta") not in by_type


def test_is_internal_ipv4_distinguishes_rfc1918_and_rfc5737() -> None:
    assert is_internal_ipv4("10.0.0.10") is True
    assert is_internal_ipv4("172.16.5.4") is True
    assert is_internal_ipv4("192.168.1.50") is True
    assert is_internal_ipv4("127.0.0.1") is True
    assert is_internal_ipv4("169.254.10.2") is True
    assert is_internal_ipv4("100.64.0.1") is True
    assert is_internal_ipv4("203.0.113.45") is False
    assert is_internal_ipv4("198.51.100.77") is False


def test_sqlite_ttl_cache_hit_expiry_and_purge(tmp_path: Path) -> None:
    db_file = tmp_path / "ti_cache.db"
    entry = ThreatIntelEnrichment(
        ioc_type="sha256",
        ioc_value=EICAR_SHA256,
        verdict="malicious",
        provider="offline-fixture",
        malicious_count=61,
        total_engines=70,
        observed_at="2026-12-30T12:45:07Z",
    )
    with ThreatIntelCache(db_file) as cache:
        assert cache.get("sha256", EICAR_SHA256, "offline-fixture", now=100.0) is None
        cache.put(entry, ttl_seconds=60, now=100.0)
        assert cache.stats() == {"entries": 1}

        hit = cache.get("sha256", EICAR_SHA256, "offline-fixture", now=130.0)
        assert hit is not None
        assert hit.cached is True
        assert hit.malicious_count == 61

        cache.put(
            entry.model_copy(update={"ioc_value": "198.51.100.40", "ioc_type": "ipv4"}),
            ttl_seconds=10,
            now=100.0,
        )
        purged = cache.purge_expired(now=120.0)
        assert purged == 1
        assert cache.stats() == {"entries": 1}

        expired = cache.get("sha256", EICAR_SHA256, "offline-fixture", now=200.0)
        assert expired is None
        assert cache.stats() == {"entries": 0}


def test_offline_provider_enriches_and_protects_private_ips() -> None:
    with ThreatIntelCache(":memory:") as cache:
        provider = OfflineFixtureProvider(TI_FIXTURES, cache=cache)

        eicar = ExtractedIOC(ioc_type="sha256", value=EICAR_SHA256, source_field="Hashes")
        first = provider.enrich(eicar)
        second = provider.enrich(eicar)
        assert first.verdict == "malicious"
        assert first.malicious_count == 61
        assert first.total_engines == 70
        assert first.cached is False
        assert second.cached is True

        internal = ExtractedIOC(
            ioc_type="ipv4",
            value="10.0.0.10",
            is_private=True,
            source_field="destination.ip",
        )
        assert provider.enrich(internal).verdict == "private"

        unknown = ExtractedIOC(
            ioc_type="ipv4",
            value="192.0.2.250",
            is_private=False,
            source_field="source.ip",
        )
        assert provider.enrich(unknown).verdict == "unknown"


def test_virustotal_provider_with_mock_fetcher_and_cache() -> None:
    calls: list[str] = []

    def _mock_fetcher(url: str, headers: dict[str, str], timeout: float) -> tuple[int, dict]:
        calls.append(url)
        assert "x-apikey" in headers
        if EICAR_SHA256 in url:
            return 200, {
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 61,
                            "suspicious": 0,
                            "harmless": 0,
                            "undetected": 2,
                        },
                        "tags": ["eicar"],
                    }
                }
            }
        if "198.51.100.99" in url:
            return 429, {}
        return 404, {}

    with ThreatIntelCache(":memory:") as cache:
        provider = VirusTotalProvider(api_key="test-placeholder", cache=cache, fetcher=_mock_fetcher)

        private_ioc = ExtractedIOC(ioc_type="ipv4", value="192.168.1.5", is_private=True, source_field="ip")
        assert provider.enrich(private_ioc).verdict == "private"
        assert len(calls) == 0

        eicar_ioc = ExtractedIOC(ioc_type="sha256", value=EICAR_SHA256, source_field="Hashes")
        r1 = provider.enrich(eicar_ioc)
        r2 = provider.enrich(eicar_ioc)
        assert r1.verdict == "malicious" and r1.malicious_count == 61 and r1.cached is False
        assert r2.cached is True
        assert len(calls) == 1

        rate_ioc = ExtractedIOC(ioc_type="ipv4", value="198.51.100.99", source_field="src")
        r_rate = provider.enrich(rate_ioc)
        assert r_rate.verdict == "unknown" and "vt-rate-limited" in r_rate.tags

        miss_ioc = ExtractedIOC(ioc_type="ipv4", value="192.0.2.12", source_field="src")
        r_miss = provider.enrich(miss_ioc)
        assert r_miss.verdict == "unknown" and "vt-not-found" in r_miss.tags


def test_triage_events_xdp_and_powershell_end_to_end() -> None:
    xdp_payload = json.loads(
        (REPO_ROOT / "detections/tests/fixtures/net_xdp_l2_guard_ddos_autoban/positive.json").read_text(
            encoding="utf-8"
        )
    )
    ps_payload = json.loads(
        (REPO_ROOT / "detections/tests/fixtures/win_sysmon_encoded_powershell/positive.json").read_text(
            encoding="utf-8"
        )
    )

    with ThreatIntelCache(":memory:") as cache:
        provider = OfflineFixtureProvider(TI_FIXTURES, cache=cache)

        xdp_cards = triage_events(xdp_payload, provider=provider, rules_dir=RULES_DIR)
        assert len(xdp_cards) == 2
        first_xdp = xdp_cards[0]
        assert "T1498" in first_xdp.mitre_techniques
        assert first_xdp.priority == "P1-CRITICAL"
        assert first_xdp.composite_score == 95
        md = render_incident_markdown(first_xdp)
        assert "T1498" in md
        assert "203.0.113.45" in md
        assert "Containment Playbook" in md

        ps_cards = triage_events(ps_payload, provider=provider, rules_dir=RULES_DIR)
        assert len(ps_cards) == 3
        eicar_card = ps_cards[0]
        assert "T1059.001" in eicar_card.mitre_techniques
        assert eicar_card.priority == "P1-CRITICAL"
        assert eicar_card.score_breakdown["threat_intel_boost"] == 15


def test_webhook_server_health_alert_and_error_guards(tmp_path: Path) -> None:
    out_dir = tmp_path / "cards"
    with ThreatIntelCache(":memory:") as cache:
        provider = OfflineFixtureProvider(TI_FIXTURES, cache=cache)
        server = create_webhook_server(
            "127.0.0.1",
            0,
            provider=provider,
            rules_dir=RULES_DIR,
            output_dir=out_dir,
        )
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
                assert resp.status == 200
                assert json.loads(resp.read().decode("utf-8")) == {"status": "ok"}

            sample_alert = {
                "_source": {
                    "@timestamp": "2026-12-30T12:00:00Z",
                    "ecs": {"version": "8.11.0"},
                    "event": {"kind": "alert", "action": "xdp_drop"},
                    "source": {"ip": "203.0.113.45", "port": 44112},
                    "destination": {"ip": "10.0.0.10", "port": 443},
                    "network": {"transport": "tcp"},
                    "threat": {"framework": "MITRE ATT&CK", "technique": {"id": "T1498"}},
                    "xdp": {"event_type": "AUTO_BAN", "pps_estimate": 2400},
                }
            }
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/webhook/alert",
                data=json.dumps(sample_alert).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                assert resp.status == 200
                body = json.loads(resp.read().decode("utf-8"))
                assert body["processed"] == 1
                assert body["incidents"][0]["priority"] == "P1-CRITICAL"

            assert len(list(out_dir.glob("*.json"))) == 1
            assert len(list(out_dir.glob("*.md"))) == 1

            bad_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/webhook/alert",
                data=b"{not-valid-json",
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                urllib.request.urlopen(bad_req, timeout=5)
                raise AssertionError("Expected HTTP 400 for malformed JSON")
            except urllib.error.HTTPError as exc:
                assert exc.code == 400

            import http.client

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.putrequest("POST", "/webhook/alert")
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length", str(MAX_BODY_BYTES + 16))
            conn.endheaders()
            assert conn.getresponse().status == 413
            conn.close()

            # Non-dict threat/event fields must not crash the handler with AttributeError.
            weird_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/webhook/alert",
                data=json.dumps({"threat": "not-a-dict", "event": "not-a-dict"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(weird_req, timeout=5) as resp:
                assert resp.status == 200
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


def test_stage4_security_hardening_url_leak_ipv6_redos_and_cache() -> None:
    import time

    from dac_pipeline.triage_bot import _strip_url_userinfo

    # 1. Internal IP inside URL must never be sent to VirusTotal
    calls: list[str] = []

    def _mock_fetcher(url: str, headers: dict[str, str], timeout: float) -> tuple[int, dict]:
        calls.append(url)
        return 200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 1}}}}

    with ThreatIntelCache(":memory:") as cache:
        vt = VirusTotalProvider(api_key="test-key", cache=cache, fetcher=_mock_fetcher)
        for bad_url in ("http://10.0.0.5/internal", "http://127.0.0.1./admin"):
            ioc = ExtractedIOC(ioc_type="url", value=bad_url, source_field="url")
            assert vt.enrich(ioc).verdict == "private"
        assert calls == []

    # 2. IPv6 URLs must not crash extract_iocs
    ipv6_iocs = extract_iocs({"u": "http://[2001:4860:4860::8888]/x"})
    assert any(i.ioc_type == "url" for i in ipv6_iocs)

    # 3. Embedded URL credentials must be stripped before storage
    assert _strip_url_userinfo("https://user:pass@evil.example.com:8443/path?k=v") == (
        "https://evil.example.com:8443/path?k=v"
    )

    # 4. Domain extraction must stay linear-time on adversarial repeated tokens
    t0 = time.perf_counter()
    extract_iocs({"blob": "a." * 4000 + "1"})
    assert (time.perf_counter() - t0) < 0.25

    # 5. Cache TTL boundary (ttl=0 expires immediately) and case-normalized provider
    with ThreatIntelCache(":memory:") as cache:
        enr = ThreatIntelEnrichment(
            ioc_type="sha256",
            ioc_value=EICAR_SHA256,
            verdict="malicious",
            provider="Offline-Fixture",
            malicious_count=1,
            total_engines=1,
            observed_at="2026-12-31T12:00:00Z",
        )
        cache.put(enr, ttl_seconds=0, now=100.0)
        assert cache.get("sha256", EICAR_SHA256, "offline-fixture", now=100.0) is None
        cache.put(enr, ttl_seconds=60, now=100.0)
        hit = cache.get("SHA256", EICAR_SHA256.upper(), "offline-fixture", now=110.0)
        assert hit is not None and hit.cached is True

    # 6. Array-valued ECS threat.technique.id and unknown URL cache key normalization
    with ThreatIntelCache(":memory:") as cache:
        cards = triage_events(
            {"threat": {"technique": {"id": ["T1498"]}}, "event": {"action": "burst"}},
            provider=OfflineFixtureProvider(TI_FIXTURES, cache=cache),
            rules_dir=RULES_DIR,
        )
        assert cards[0].mitre_techniques == ["T1498"]

    # 7. Failed-only VT stats must resolve to unknown, not clean, and cache 404 under normalized domain key
    url_calls: list[str] = []

    def _stats_fetcher(url: str, headers: dict[str, str], timeout: float) -> tuple[int, dict]:
        url_calls.append(url)
        if "absent.example.invalid" in url:
            return 404, {}
        return 200, {"data": {"attributes": {"last_analysis_stats": {"failure": 2, "timeout": 1}}}}

    with ThreatIntelCache(":memory:") as cache:
        vt2 = VirusTotalProvider(api_key="test-key", cache=cache, fetcher=_stats_fetcher)
        assert (
            vt2.enrich(
                ExtractedIOC(ioc_type="url", value="https://absent.example.invalid/p", source_field="u")
            ).verdict
            == "unknown"
        )
        cached_dom = vt2.enrich(
            ExtractedIOC(ioc_type="domain", value="absent.example.invalid", source_field="d")
        )
        assert cached_dom.cached is True
        assert len(url_calls) == 1

        fail_only = vt2.enrich(
            ExtractedIOC(ioc_type="domain", value="inconclusive.example.invalid", source_field="d")
        )
        assert fail_only.verdict == "unknown"

