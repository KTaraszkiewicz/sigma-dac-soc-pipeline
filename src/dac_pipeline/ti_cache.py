"""SQLite-backed TTL cache for Threat Intelligence enrichment lookups."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Self

from pydantic import ValidationError

from dac_pipeline.models import ThreatIntelEnrichment

DEFAULT_TTL_SECONDS = 86_400
DEFAULT_MAX_ENTRIES = 10_000

_CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS ti_cache (
    ioc_type TEXT NOT NULL,
    ioc_value TEXT NOT NULL,
    provider TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    cached_at REAL NOT NULL,
    ttl_seconds INTEGER NOT NULL,
    PRIMARY KEY (ioc_type, ioc_value, provider)
)
"""


class ThreatIntelCache:
    """Stores ThreatIntelEnrichment responses in SQLite with per-entry TTL."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        max_entries: int = DEFAULT_MAX_ENTRIES,
    ) -> None:
        self._db_target = str(db_path)
        self._max_entries = max_entries
        if self._db_target != ":memory:":
            Path(self._db_target).parent.mkdir(parents=True, exist_ok=True)
        # Allow multi-threaded webhook handlers to share the same cache safely.
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self._db_target, check_same_thread=False, timeout=10.0)
        if self._db_target != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute(_CREATE_TABLE_SQL)
        self._conn.commit()

    def get(
        self,
        ioc_type: str,
        ioc_value: str,
        provider: str,
        now: float | None = None,
    ) -> ThreatIntelEnrichment | None:
        ts = time.time() if now is None else now
        norm_type = ioc_type.lower()
        norm_value = ioc_value.lower()
        norm_provider = provider.lower()
        with self._lock:
            row = self._conn.execute(
                """
                SELECT payload_json, cached_at, ttl_seconds
                FROM ti_cache
                WHERE ioc_type = ? AND ioc_value = ? AND provider = ?
                """,
                (norm_type, norm_value, norm_provider),
            ).fetchone()
            if row is None:
                return None

            payload_json, cached_at, ttl_seconds = row
            if (ts - float(cached_at)) >= int(ttl_seconds):
                self._conn.execute(
                    """
                    DELETE FROM ti_cache
                    WHERE ioc_type = ? AND ioc_value = ? AND provider = ?
                    """,
                    (norm_type, norm_value, norm_provider),
                )
                self._conn.commit()
                return None

        try:
            payload = json.loads(payload_json)
            payload["cached"] = True
            return ThreatIntelEnrichment.model_validate(payload)
        except (json.JSONDecodeError, ValidationError, TypeError):
            with self._lock:
                self._conn.execute(
                    """
                    DELETE FROM ti_cache
                    WHERE ioc_type = ? AND ioc_value = ? AND provider = ?
                    """,
                    (norm_type, norm_value, norm_provider),
                )
                self._conn.commit()
            return None

    def put(
        self,
        enrichment: ThreatIntelEnrichment,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        now: float | None = None,
    ) -> None:
        ts = time.time() if now is None else now
        record = enrichment.model_dump()
        record["cached"] = False
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO ti_cache (ioc_type, ioc_value, provider, payload_json, cached_at, ttl_seconds)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(ioc_type, ioc_value, provider) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    cached_at = excluded.cached_at,
                    ttl_seconds = excluded.ttl_seconds
                """,
                (
                    enrichment.ioc_type.lower(),
                    enrichment.ioc_value.lower(),
                    enrichment.provider.lower(),
                    json.dumps(record),
                    ts,
                    ttl_seconds,
                ),
            )
            if self._max_entries > 0:
                self._conn.execute(
                    """
                    DELETE FROM ti_cache
                    WHERE rowid IN (
                        SELECT rowid FROM ti_cache
                        ORDER BY cached_at ASC
                        LIMIT MAX(0, (SELECT COUNT(*) FROM ti_cache) - ?)
                    )
                    """,
                    (self._max_entries,),
                )
            self._conn.commit()

    def purge_expired(self, now: float | None = None) -> int:
        ts = time.time() if now is None else now
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM ti_cache WHERE (? - cached_at) >= ttl_seconds",
                (ts,),
            )
            self._conn.commit()
            return cur.rowcount

    def stats(self) -> dict[str, int]:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) FROM ti_cache").fetchone()
            return {"entries": int(row[0]) if row else 0}

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
