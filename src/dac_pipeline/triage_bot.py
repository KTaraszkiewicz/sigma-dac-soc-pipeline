"""SOAR alert enrichment, composite risk scoring, Incident Cards, and webhook server."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Protocol

import yaml

from dac_pipeline.evaluator import evaluate_event
from dac_pipeline.models import (
    AlertEvent,
    ExtractedIOC,
    IncidentCard,
    PriorityLevel,
    SeverityLevel,
    ThreatIntelEnrichment,
    VerdictType,
)
from dac_pipeline.ti_cache import DEFAULT_TTL_SECONDS, ThreatIntelCache

MAX_BODY_BYTES = 1_048_576  # 1 MiB ceiling against oversized webhook payloads
MAX_RESPONSE_BYTES = 2_097_152  # 2 MiB ceiling for upstream HTTP responses
WEBHOOK_SOCKET_TIMEOUT = 10.0

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
_URL_RE = re.compile(r"https?://(?:\[[0-9a-fA-F:]+\]|[^\s\"'<>)\]])[^\s\"'<>)]*", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}$"
)
_MITRE_TAG_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)

# Explicitly enumerate non-public/internal blocks instead of relying on
# IPv4Address.is_private, which in Python 3.11+ also classifies RFC 5737
# documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) as private.
_INTERNAL_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)
_IGNORED_PYTHON_MODULES = frozenset({"os.path", "sys.argv", "socket.socket", "pty.spawn"})

_IGNORED_FILE_EXTENSIONS = frozenset(
    {
        "exe",
        "dll",
        "ps1",
        "bat",
        "sh",
        "py",
        "yml",
        "yaml",
        "json",
        "txt",
        "cron",
        "deb",
        "xlsx",
        "hta",
        "vbs",
        "cmd",
        "log",
        "sys",
        "cfg",
        "conf",
        "xml",
        "bin",
        "msi",
        "csv",
        "pdf",
        "doc",
        "docx",
        "zip",
        "gz",
        "tar",
        "so",
        "d",
    }
)

_SEVERITY_SCORE: dict[SeverityLevel, int] = {
    "informational": 15,
    "low": 30,
    "medium": 50,
    "high": 70,
    "critical": 85,
}

HIGH_IMPACT_TECHNIQUES = frozenset({"T1003.001", "T1548.003", "T1070.001", "T1498", "T1059.004"})

DEFAULT_PLAYBOOK: list[str] = [
    "Validate alert context against surrounding host/network telemetry to rule out authorized activity.",
    "Preserve raw event logs and relevant process/network artifacts for forensic timeline reconstruction.",
    "Escalate confirmed malicious indicators to SOC Tier 2 and block external IOCs at perimeter controls.",
]

MITRE_PLAYBOOKS: dict[str, list[str]] = {
    "T1003.001": [
        "Isolate the affected Windows endpoint immediately from the corporate network.",
        "Collect volatile process memory and Sysmon EID 1/10 telemetry for the source binary.",
        "Force credential rotation for accounts active on the host and audit Kerberos/NTLM logons.",
    ],
    "T1059.001": [
        "Decode the Base64 PowerShell payload offline in an isolated sandbox (do not execute).",
        "Correlate parent process, ScriptBlock logs (EID 4104), and outbound HTTP/DNS connections.",
        "Quarantine dropped payloads and revoke exposed user session tokens if execution succeeded.",
    ],
    "T1053.005": [
        "Inspect the newly created task XML definition via Task Scheduler or Autoruns.",
        "Verify the referenced executable/script hash against Threat Intelligence and allowlists.",
        "Disable and remove unauthorized tasks after exporting forensic artifacts.",
    ],
    "T1021.002": [
        "Identify the initiating source host and compromised account across Security EID 4624/5145.",
        "Restrict SMB lateral movement paths and disable unused administrative shares where feasible.",
        "Check target hosts for remote service creation (EID 7045) and staged executables.",
    ],
    "T1070.001": [
        "Treat log clearing as high-confidence defense evasion; verify SIEM forwarding continuity.",
        "Pivot immediately to forwarded/off-host logs collected prior to the clear timestamp.",
        "Investigate user privileges and interactive session origin for unauthorized access.",
    ],
    "T1053.003": [
        "Inspect /etc/crontab, /etc/cron.d/, and /var/spool/cron/ for unauthorized schedules.",
        "Hash and preserve referenced scripts or binaries before removing the persistence entry.",
        "Audit SSH authorized_keys and recent package/sudo logs on the host.",
    ],
    "T1548.003": [
        "Capture a read-only diff of /etc/sudoers and /etc/sudoers.d/ against configuration baseline.",
        "Identify the actor's auid/session and review all commands executed with elevated privileges.",
        "Revert unauthorized NOPASSWD entries via visudo and rotate affected host credentials.",
    ],
    "T1059.004": [
        "Sever the active outbound socket and isolate the Linux container or host.",
        "Capture running process tree, open file descriptors (/proc/<pid>/fd), and recent execve logs.",
        "Block the destination C2 IP/port at egress firewall and hunt fleet-wide for matching beacons.",
    ],
    "T1498": [
        "Confirm kernel-level XDP AUTO_BAN drop counters via Prometheus/Grafana telemetry.",
        "Verify whether the source IP belongs to an external flooder or a misconfigured internal probe.",
        "Maintain upstream rate-limiting/ACL mitigation and export the ECS alert bundle to incident log.",
    ],
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_internal_ipv4(ip_str: str) -> bool:
    """Return True for RFC1918, loopback, link-local, CGNAT, or unspecified IPv4."""
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in _INTERNAL_NETWORKS)


def is_internal_ip(ip_str: str) -> bool:
    """Return True for non-public/internal IPv4 or IPv6 (preserving RFC 5737 test nets)."""
    cleaned = ip_str.strip().rstrip(".")
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return is_internal_ipv4(str(addr.ipv4_mapped))
        return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast
    return any(addr in net for net in _INTERNAL_NETWORKS)


def _strip_url_userinfo(raw_url: str) -> str:
    """Strip embedded user:pass@ credentials before storing URLs as IOCs."""
    try:
        parsed = urllib.parse.urlsplit(raw_url)
    except ValueError:
        return raw_url
    if parsed.username is None and parsed.password is None:
        return raw_url
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parsed.port}" if parsed.port else host
    return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))


def _walk_strings(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            items.extend(_walk_strings(value, path))
    elif isinstance(obj, list):
        for idx, value in enumerate(obj):
            path = f"{prefix}[{idx}]"
            items.extend(_walk_strings(value, path))
    elif isinstance(obj, str) and obj.strip():
        items.append((prefix, obj))
    return items


def extract_iocs(event: dict[str, Any]) -> list[ExtractedIOC]:
    """Extract deduplicated IPv4, SHA-256, URL, and domain IOCs from an event dict."""
    extracted: list[ExtractedIOC] = []
    seen: set[tuple[str, str]] = set()

    def _add(ioc_type: str, value: str, field: str, is_private: bool = False) -> None:
        key = (ioc_type, value)
        if key in seen:
            return
        seen.add(key)
        extracted.append(
            ExtractedIOC(
                ioc_type=ioc_type,  # type: ignore[arg-type]
                value=value,
                is_private=is_private,
                source_field=field,
            )
        )

    for field, text in _walk_strings(event):
        for raw_ip in _IPV4_RE.findall(text):
            try:
                ipaddress.IPv4Address(raw_ip)
            except ValueError:
                continue
            _add("ipv4", raw_ip, field, is_private=is_internal_ipv4(raw_ip))

        for raw_hash in _SHA256_RE.findall(text):
            _add("sha256", raw_hash.lower(), field)

        for raw_url in _URL_RE.findall(text):
            cleaned = _strip_url_userinfo(raw_url.rstrip(".,;:)'\""))
            try:
                parsed = urllib.parse.urlparse(cleaned)
                host = (parsed.hostname or "").lower().rstrip(".")
            except ValueError:
                continue
            _add("url", cleaned, field, is_private=is_internal_ip(host) if host else False)
            if host and not _IPV4_RE.fullmatch(host) and "." in host and ":" not in host:
                tld = host.rsplit(".", 1)[-1]
                if tld not in _IGNORED_FILE_EXTENSIONS:
                    _add("domain", host, field)

        # Bound token length to <=253 chars (RFC 1035) to eliminate regex backtracking.
        stripped_urls = _URL_RE.sub(" ", text)
        for token in stripped_urls.split():
            if "\\" in token or "/" in token or token.lower().startswith("http"):
                continue
            candidate = token.strip(".,;:()'\"[]").lower()
            if not candidate or len(candidate) > 253 or "." not in candidate:
                continue
            if _DOMAIN_RE.fullmatch(candidate) is None:
                continue
            tld = candidate.rsplit(".", 1)[-1]
            if tld in _IGNORED_FILE_EXTENSIONS:
                continue
            if candidate in {"system.diagnostics", "microsoft.windows"} | _IGNORED_PYTHON_MODULES:
                continue
            _add("domain", candidate, field)

    return extracted


class ThreatIntelProvider(Protocol):
    """Protocol implemented by offline and live Threat Intelligence providers."""

    def enrich(self, ioc: ExtractedIOC) -> ThreatIntelEnrichment: ...


def _private_enrichment(ioc: ExtractedIOC, provider_name: str) -> ThreatIntelEnrichment:
    return ThreatIntelEnrichment(
        ioc_type=ioc.ioc_type,
        ioc_value=ioc.value,
        verdict="private",
        provider=provider_name,
        tags=["internal-network-not-queried"],
        observed_at=_utc_now_iso(),
    )


def _unknown_enrichment(
    ioc: ExtractedIOC,
    provider_name: str,
    tags: list[str] | None = None,
    lookup_type: str | None = None,
    lookup_value: str | None = None,
) -> ThreatIntelEnrichment:
    return ThreatIntelEnrichment(
        ioc_type=lookup_type or ioc.ioc_type,
        ioc_value=lookup_value or ioc.value,
        verdict="unknown",
        provider=provider_name,
        tags=tags or [],
        observed_at=_utc_now_iso(),
    )


def _lookup_key_for_ioc(ioc: ExtractedIOC) -> tuple[str, str]:
    if ioc.ioc_type == "url":
        try:
            host = (urllib.parse.urlparse(ioc.value).hostname or "").lower().rstrip(".")
        except ValueError:
            return ("domain", "")
        if not host:
            return ("domain", "")
        try:
            ipaddress.ip_address(host)
            return ("ipv4", host) if "." in host else ("ipv6", host)
        except ValueError:
            return ("domain", host)
    return (ioc.ioc_type, ioc.value.lower().rstrip("."))


def _is_non_public_lookup(lookup_type: str, lookup_value: str) -> bool:
    if lookup_type in {"ipv4", "ipv6"}:
        return is_internal_ip(lookup_value)
    if lookup_type == "domain":
        return is_internal_ip(lookup_value) or lookup_value in {"localhost", "localhost.localdomain"}
    return False


class OfflineFixtureProvider:
    """Deterministic TI provider backed by local JSON fixtures and SQLite TTL cache."""

    provider_name = "offline-fixture"

    def __init__(
        self,
        fixtures_path: Path,
        cache: ThreatIntelCache | None = None,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
    ) -> None:
        self.fixtures_path = fixtures_path
        self.cache = cache
        self.ttl_seconds = ttl_seconds
        self._data: dict[str, dict[str, dict[str, Any]]] = json.loads(
            fixtures_path.read_text(encoding="utf-8")
        )

    def enrich(self, ioc: ExtractedIOC) -> ThreatIntelEnrichment:
        if ioc.ioc_type == "ipv4" and ioc.is_private:
            return _private_enrichment(ioc, self.provider_name)

        lookup_type, lookup_value = _lookup_key_for_ioc(ioc)
        if _is_non_public_lookup(lookup_type, lookup_value):
            return _private_enrichment(ioc, self.provider_name)
        if not lookup_value:
            return _unknown_enrichment(ioc, self.provider_name)

        if self.cache is not None:
            cached = self.cache.get(lookup_type, lookup_value, self.provider_name)
            if cached is not None:
                return cached

        bucket = self._data.get(lookup_type, {})
        record = bucket.get(lookup_value)
        if record is None:
            enrichment = _unknown_enrichment(
                ioc,
                self.provider_name,
                tags=["not-in-offline-fixture"],
                lookup_type=lookup_type,
                lookup_value=lookup_value,
            )
        else:
            enrichment = ThreatIntelEnrichment(
                ioc_type=lookup_type,
                ioc_value=lookup_value,
                verdict=record["verdict"],
                provider=record.get("provider", self.provider_name),
                malicious_count=int(record.get("malicious_count", 0)),
                suspicious_count=int(record.get("suspicious_count", 0)),
                harmless_count=int(record.get("harmless_count", 0)),
                undetected_count=int(record.get("undetected_count", 0)),
                total_engines=int(record.get("total_engines", 0)),
                tags=list(record.get("tags", [])),
                report_url=record.get("report_url"),
                cached=False,
                observed_at=record.get("observed_at", _utc_now_iso()),
            )

        if self.cache is not None:
            self.cache.put(
                enrichment.model_copy(update={"provider": self.provider_name}),
                ttl_seconds=self.ttl_seconds,
            )
        return enrichment


FetcherFn = Callable[[str, dict[str, str], float], tuple[int, dict[str, Any]]]


class _NoRedirectWithApiKey(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so the VirusTotal x-apikey header is never forwarded."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        return None


def _default_vt_fetcher(url: str, headers: dict[str, str], timeout: float) -> tuple[int, dict[str, Any]]:
    opener = urllib.request.build_opener(_NoRedirectWithApiKey())
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                return 502, {}
            return resp.status, json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read(MAX_RESPONSE_BYTES).decode("utf-8", errors="ignore")
        try:
            payload = json.loads(body) if body else {}
        except json.JSONDecodeError:
            payload = {}
        return exc.code, payload


class VirusTotalProvider:
    """Live VirusTotal API v3 lookup provider with SQLite TTL cache and privacy guard."""

    provider_name = "virustotal-v3"
    base_url = "https://www.virustotal.com/api/v3"

    def __init__(
        self,
        api_key: str | None = None,
        cache: ThreatIntelCache | None = None,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        timeout: float = 10.0,
        fetcher: FetcherFn | None = None,
    ) -> None:
        self._api_key = api_key if api_key is not None else os.environ.get("VT_API_KEY", "")
        self.cache = cache
        self.ttl_seconds = ttl_seconds
        self.timeout = timeout
        self._fetcher = fetcher or _default_vt_fetcher

    def _endpoint_for(self, lookup_type: str, lookup_value: str) -> str | None:
        if lookup_type == "sha256":
            return f"{self.base_url}/files/{urllib.parse.quote(lookup_value, safe='')}"
        if lookup_type == "ipv4":
            return f"{self.base_url}/ip_addresses/{urllib.parse.quote(lookup_value, safe='')}"
        if lookup_type == "domain":
            return f"{self.base_url}/domains/{urllib.parse.quote(lookup_value, safe='')}"
        return None

    def enrich(self, ioc: ExtractedIOC) -> ThreatIntelEnrichment:
        if ioc.ioc_type == "ipv4" and ioc.is_private:
            return _private_enrichment(ioc, self.provider_name)

        lookup_type, lookup_value = _lookup_key_for_ioc(ioc)
        if _is_non_public_lookup(lookup_type, lookup_value):
            return _private_enrichment(ioc, self.provider_name)
        endpoint = self._endpoint_for(lookup_type, lookup_value)
        if endpoint is None:
            return _unknown_enrichment(ioc, self.provider_name)

        if self.cache is not None:
            cached = self.cache.get(lookup_type, lookup_value, self.provider_name)
            if cached is not None:
                return cached

        if not self._api_key:
            return _unknown_enrichment(ioc, self.provider_name, tags=["vt-api-key-missing"])

        try:
            status, payload = self._fetcher(endpoint, {"x-apikey": self._api_key}, self.timeout)
        except Exception:
            return _unknown_enrichment(ioc, self.provider_name, tags=["vt-lookup-error"])

        if status == 404:
            enrichment = _unknown_enrichment(
                ioc,
                self.provider_name,
                tags=["vt-not-found"],
                lookup_type=lookup_type,
                lookup_value=lookup_value,
            )
        elif status == 429:
            return _unknown_enrichment(
                ioc,
                self.provider_name,
                tags=["vt-rate-limited"],
                lookup_type=lookup_type,
                lookup_value=lookup_value,
            )
        elif status != 200:
            return _unknown_enrichment(
                ioc,
                self.provider_name,
                tags=[f"vt-http-{status}"],
                lookup_type=lookup_type,
                lookup_value=lookup_value,
            )
        else:
            data = payload.get("data") if isinstance(payload, dict) else None
            attrs = data.get("attributes") if isinstance(data, dict) else None
            stats = attrs.get("last_analysis_stats") if isinstance(attrs, dict) else None
            if not isinstance(stats, dict):
                return _unknown_enrichment(
                    ioc,
                    self.provider_name,
                    tags=["vt-malformed-response"],
                    lookup_type=lookup_type,
                    lookup_value=lookup_value,
                )

            def _safe_int(val: Any) -> int:
                if isinstance(val, bool) or not isinstance(val, (int, float)):
                    return 0
                return max(0, int(val)) if val == val else 0  # guard NaN

            mal = _safe_int(stats.get("malicious", 0))
            susp = _safe_int(stats.get("suspicious", 0))
            harmless = _safe_int(stats.get("harmless", 0))
            undetected = _safe_int(stats.get("undetected", 0))
            conclusive = mal + susp + harmless + undetected
            total = sum(_safe_int(v) for v in stats.values())
            verdict: VerdictType = (
                "malicious"
                if mal > 0
                else "suspicious"
                if susp > 0
                else "clean"
                if conclusive > 0
                else "unknown"
            )
            gui_segment = {"sha256": "file", "ipv4": "ip-address", "domain": "domain"}[lookup_type]
            raw_tags = attrs.get("tags", []) if isinstance(attrs, dict) else []
            tags = [str(t) for t in raw_tags[:8]] if isinstance(raw_tags, list) else []
            quoted_val = urllib.parse.quote(lookup_value, safe="")
            enrichment = ThreatIntelEnrichment(
                ioc_type=lookup_type,
                ioc_value=lookup_value,
                verdict=verdict,
                provider=self.provider_name,
                malicious_count=mal,
                suspicious_count=susp,
                harmless_count=harmless,
                undetected_count=undetected,
                total_engines=total,
                tags=tags,
                report_url=f"https://www.virustotal.com/gui/{gui_segment}/{quoted_val}",
                cached=False,
                observed_at=_utc_now_iso(),
            )

        if self.cache is not None:
            self.cache.put(enrichment, ttl_seconds=self.ttl_seconds)
        return enrichment


def compute_priority(
    base_severity: SeverityLevel,
    mitre_techniques: list[str],
    enrichments: list[ThreatIntelEnrichment],
) -> tuple[int, PriorityLevel, dict[str, int]]:
    base_score = _SEVERITY_SCORE[base_severity]
    mitre_boost = 10 if any(t.upper() in HIGH_IMPACT_TECHNIQUES for t in mitre_techniques) else 0
    if any(e.verdict == "malicious" for e in enrichments):
        ti_boost = 15
    elif any(e.verdict == "suspicious" for e in enrichments):
        ti_boost = 8
    else:
        ti_boost = 0

    score = min(100, base_score + mitre_boost + ti_boost)
    if score >= 85:
        priority: PriorityLevel = "P1-CRITICAL"
    elif score >= 65:
        priority = "P2-HIGH"
    elif score >= 40:
        priority = "P3-MEDIUM"
    else:
        priority = "P4-LOW"

    return score, priority, {
        "base_severity": base_score,
        "mitre_impact_boost": mitre_boost,
        "threat_intel_boost": ti_boost,
    }


def _select_playbook(mitre_techniques: list[str]) -> list[str]:
    steps: list[str] = []
    for tech in mitre_techniques:
        for step in MITRE_PLAYBOOKS.get(tech.upper(), []):
            if step not in steps:
                steps.append(step)
    return steps or list(DEFAULT_PLAYBOOK)


def _extract_rule_mitre_techniques(tags: list[Any]) -> list[str]:
    techniques: list[str] = []
    for tag in tags:
        m = _MITRE_TAG_RE.match(str(tag).strip())
        if m:
            tech = m.group(1).upper()
            if tech not in techniques:
                techniques.append(tech)
    return techniques


def _load_sigma_rules(rules_dir: Path) -> list[dict[str, Any]]:
    rule_files = sorted(rules_dir.rglob("*.yml")) + sorted(rules_dir.rglob("*.yaml"))
    return [yaml.safe_load(p.read_text(encoding="utf-8")) for p in rule_files]


def _normalize_to_alert(raw_item: dict[str, Any], rules: list[dict[str, Any]]) -> AlertEvent:
    # Case 1: Pre-wrapped AlertEvent payload.
    if "rule_title" in raw_item and isinstance(raw_item.get("event"), dict):
        return AlertEvent.model_validate(raw_item)

    # Case 2: OpenSearch Alerting webhook wrapper.
    event = raw_item.get("_source") if isinstance(raw_item.get("_source"), dict) else raw_item

    # Case 3: Auto-correlate raw telemetry against local Sigma rules.
    for rule in rules:
        try:
            matched = evaluate_event(rule, event)
        except Exception:
            continue
        if matched:
            level = str(rule.get("level", "medium")).lower()
            if level not in _SEVERITY_SCORE:
                level = "medium"
            return AlertEvent(
                rule_id=str(rule.get("id")) if rule.get("id") else None,
                rule_title=str(rule["title"]),
                level=level,  # type: ignore[arg-type]
                mitre_tags=_extract_rule_mitre_techniques(rule.get("tags", [])),
                event=event,
            )

    # Case 4: Unmatched native ECS alert (preserve scalar or array threat.technique.id).
    threat_block = event.get("threat")
    tech_block = threat_block.get("technique") if isinstance(threat_block, dict) else None
    raw_threat_id = tech_block.get("id") if isinstance(tech_block, dict) else None
    if isinstance(raw_threat_id, list):
        mitre = list(
            dict.fromkeys(
                item.strip().upper()
                for item in raw_threat_id
                if isinstance(item, str) and item.strip()
            )
        )
    elif isinstance(raw_threat_id, str) and raw_threat_id.strip():
        mitre = [raw_threat_id.strip().upper()]
    else:
        mitre = []
    event_block = event.get("event")
    event_action = event_block.get("action") if isinstance(event_block, dict) else None
    fallback_title = str(
        raw_item.get("monitor_name")
        or event_action
        or "Unmatched Telemetry Alert"
    )
    return AlertEvent(
        rule_title=fallback_title,
        level="medium",
        mitre_tags=mitre,
        event=event,
    )


def triage_alert(alert: AlertEvent, provider: ThreatIntelProvider) -> IncidentCard:
    """Enrich an AlertEvent, score priority, attach playbook, and build an IncidentCard."""
    iocs = extract_iocs(alert.event)
    enrichments = [provider.enrich(ioc) for ioc in iocs]
    mitre = list(dict.fromkeys(t.upper() for t in alert.mitre_tags))
    score, priority, breakdown = compute_priority(alert.level, mitre, enrichments)
    now_dt = datetime.now(timezone.utc)
    incident_id = f"INC-{now_dt.strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}"

    return IncidentCard(
        incident_id=incident_id,
        generated_at=now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        rule_id=alert.rule_id,
        rule_title=alert.rule_title,
        base_severity=alert.level,
        composite_score=score,
        priority=priority,
        score_breakdown=breakdown,
        mitre_techniques=mitre,
        extracted_iocs=iocs,
        enrichments=enrichments,
        containment_playbook=_select_playbook(mitre),
        raw_event=alert.event,
    )


def triage_events(
    payload: Any,
    provider: ThreatIntelProvider,
    rules_dir: Path | None = None,
) -> list[IncidentCard]:
    """Triage one JSON event dict or a list of event dicts into IncidentCards."""
    items = payload if isinstance(payload, list) else [payload]
    rules = _load_sigma_rules(rules_dir) if rules_dir and rules_dir.exists() else []
    cards: list[IncidentCard] = []
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("Each alert input item must be a JSON object.")
        alert = _normalize_to_alert(item, rules)
        cards.append(triage_alert(alert, provider))
    return cards


def _escape_md_cell(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("`", "'")
    )


def render_incident_markdown(card: IncidentCard) -> str:
    """Render an IncidentCard as a structured SOC Analyst Markdown report."""
    mitre_str = (
        ", ".join(f"`{_escape_md_cell(t)}`" for t in card.mitre_techniques)
        if card.mitre_techniques
        else "None"
    )
    safe_title = _escape_md_cell(card.rule_title)
    raw_json = json.dumps(card.raw_event, indent=2)
    fence = "````" if "```" in raw_json else "```"
    lines = [
        f"## {card.incident_id} — {safe_title}",
        "",
        f"- **Priority:** `{card.priority}` (Composite Score: **{card.composite_score}/100**)",
        f"- **Base Severity:** `{card.base_severity}`",
        f"- **Rule ID:** `{card.rule_id or 'N/A'}`",
        f"- **MITRE ATT&CK:** {mitre_str}",
        f"- **Generated At:** `{card.generated_at}`",
        (
            f"- **Score Breakdown:** base `{card.score_breakdown.get('base_severity', 0)}` "
            f"+ MITRE `{card.score_breakdown.get('mitre_impact_boost', 0)}` "
            f"+ TI `{card.score_breakdown.get('threat_intel_boost', 0)}`"
        ),
        "",
        "### IOC Enrichment",
        "",
    ]

    if card.enrichments:
        lines.append("| Type | Indicator | Verdict | Detections | Provider | Cached |")
        lines.append("| :--- | :--- | :--- | :---: | :--- | :---: |")
        for enr in card.enrichments:
            ratio = f"{enr.malicious_count}/{enr.total_engines}" if enr.total_engines else "-"
            lines.append(
                f"| `{_escape_md_cell(enr.ioc_type)}` | `{_escape_md_cell(enr.ioc_value)}` | "
                f"**{enr.verdict}** | {ratio} | `{_escape_md_cell(enr.provider)}` | "
                f"{'yes' if enr.cached else 'no'} |"
            )
    else:
        lines.append("_No external or hash IOCs extracted from this event._")

    lines.extend(["", "### Containment Playbook", ""])
    for step in card.containment_playbook:
        lines.append(f"- [ ] {step}")

    lines.extend(
        [
            "",
            "### Raw Telemetry Excerpt",
            "",
            f"{fence}json",
            raw_json,
            fence,
            "",
        ]
    )
    return "\n".join(lines)


def create_webhook_server(
    host: str,
    port: int,
    provider: ThreatIntelProvider,
    rules_dir: Path | None = None,
    output_dir: Path | None = None,
) -> ThreadingHTTPServer:
    """Create a hardened local HTTP webhook server for OpenSearch Alerting."""
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
    cached_rules = _load_sigma_rules(rules_dir) if rules_dir and rules_dir.exists() else []

    class _WebhookHandler(BaseHTTPRequestHandler):
        timeout = WEBHOOK_SOCKET_TIMEOUT

        def _send_json(self, status_code: int, body: dict[str, Any]) -> None:
            encoded = json.dumps(body).encode("utf-8")
            try:
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(encoded)))
                if status_code >= 400:
                    self.send_header("Connection", "close")
                    self.close_connection = True
                self.end_headers()
                self.wfile.write(encoded)
                self.wfile.flush()
            except (BrokenPipeError, ConnectionError):
                return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self._send_json(200, {"status": "ok"})
            else:
                self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/webhook/alert":
                self._send_json(404, {"error": "not found"})
                return

            if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
                self._send_json(400, {"error": "chunked Transfer-Encoding not supported"})
                return

            cl_headers = self.headers.get_all("Content-Length") or []
            if len(cl_headers) > 1:
                self._send_json(400, {"error": "duplicate Content-Length headers"})
                return

            raw_cl = cl_headers[0].strip() if cl_headers else "0"
            if not raw_cl.isascii() or not raw_cl.isdigit():
                self._send_json(400, {"error": "invalid Content-Length header"})
                return

            content_length = int(raw_cl)
            if content_length > MAX_BODY_BYTES:
                self._send_json(413, {"error": f"payload exceeds {MAX_BODY_BYTES} bytes"})
                return

            try:
                raw_body = self.rfile.read(content_length)
            except (TimeoutError, ConnectionError):
                self._send_json(408, {"error": "request body read timed out"})
                return

            if len(raw_body) != content_length:
                self._send_json(400, {"error": "incomplete request body"})
                return

            try:
                payload = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "invalid JSON payload"})
                return

            try:
                items = payload if isinstance(payload, list) else [payload]
                cards: list[IncidentCard] = []
                for item in items:
                    if not isinstance(item, dict):
                        raise ValueError("Each alert input item must be a JSON object.")
                    alert = _normalize_to_alert(item, cached_rules)
                    cards.append(triage_alert(alert, provider))
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return

            if output_dir is not None:
                for card in cards:
                    (output_dir / f"{card.incident_id}.json").write_text(
                        card.model_dump_json(indent=2),
                        encoding="utf-8",
                    )
                    (output_dir / f"{card.incident_id}.md").write_text(
                        render_incident_markdown(card),
                        encoding="utf-8",
                    )

            self._send_json(
                200,
                {
                    "processed": len(cards),
                    "incidents": [card.model_dump() for card in cards],
                },
            )

        def log_message(self, format: str, *args: object) -> None:
            return

    return ThreadingHTTPServer((host, port), _WebhookHandler)
