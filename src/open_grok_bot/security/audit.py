"""Tamper-evident append-only audit log with SHA-256 hash chaining."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from open_grok_bot.security.guardrails import redact_obj

GENESIS_HASH = "0" * 64


class AuditEntry(BaseModel):
    """A single immutable, hash-chained audit record."""

    seq: int
    timestamp: str
    event_type: str
    tenant: str
    actor: str
    channel: str
    correlation_id: str
    payload: dict[str, Any]
    prev_hash: str
    entry_hash: str


class AuditVerificationResult(BaseModel):
    """Outcome of verifying the SHA-256 hash chain across all audit entries."""

    valid: bool
    checked_entries: int
    broken_at_seq: int | None = None
    reason: str


def _compute_entry_hash(
    *,
    seq: int,
    timestamp: str,
    event_type: str,
    tenant: str,
    actor: str,
    channel: str,
    correlation_id: str,
    payload_json: str,
    prev_hash: str,
) -> str:
    canonical = json.dumps(
        {
            "seq": seq,
            "timestamp": timestamp,
            "event_type": event_type,
            "tenant": tenant,
            "actor": actor,
            "channel": channel,
            "correlation_id": correlation_id,
            "payload": payload_json,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditLog:
    """Append-only SQLite + optional JSONL audit log with SHA-256 hash chaining."""

    def __init__(self, db_path: Path, jsonl_path: Path | None = None) -> None:
        self.db_path = db_path
        self.jsonl_path = jsonl_path
        self._lock = threading.Lock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        if self.jsonl_path is not None:
            self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    tenant TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    correlation_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_tenant_seq ON audit_events (tenant, seq DESC)"
            )

    def record(
        self,
        *,
        event_type: str,
        tenant: str,
        actor: str,
        channel: str,
        correlation_id: str,
        payload: dict[str, Any] | None = None,
    ) -> AuditEntry:
        """Append a redacted, hash-chained entry to SQLite and optional JSONL mirror."""
        clean_payload: dict[str, Any] = redact_obj(payload or {})
        payload_json = json.dumps(
            clean_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
        )
        timestamp = datetime.now(tz=UTC).isoformat()

        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT seq, entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            if row is None:
                seq = 1
                prev_hash = GENESIS_HASH
            else:
                seq = int(row["seq"]) + 1
                prev_hash = str(row["entry_hash"])

            entry_hash = _compute_entry_hash(
                seq=seq,
                timestamp=timestamp,
                event_type=event_type,
                tenant=tenant,
                actor=actor,
                channel=channel,
                correlation_id=correlation_id,
                payload_json=payload_json,
                prev_hash=prev_hash,
            )

            conn.execute(
                """
                INSERT INTO audit_events (
                    seq, timestamp, event_type, tenant, actor, channel,
                    correlation_id, payload_json, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    seq,
                    timestamp,
                    event_type,
                    tenant,
                    actor,
                    channel,
                    correlation_id,
                    payload_json,
                    prev_hash,
                    entry_hash,
                ),
            )

        entry = AuditEntry(
            seq=seq,
            timestamp=timestamp,
            event_type=event_type,
            tenant=tenant,
            actor=actor,
            channel=channel,
            correlation_id=correlation_id,
            payload=clean_payload,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

        if self.jsonl_path is not None:
            with self._lock, self.jsonl_path.open("a", encoding="utf-8") as fh:
                fh.write(entry.model_dump_json() + "\n")

        return entry

    def tail(self, *, limit: int = 50, tenant: str | None = None) -> list[AuditEntry]:
        """Return the most recent audit entries in ascending sequence order."""
        with self._connect() as conn:
            if tenant is not None:
                rows = conn.execute(
                    "SELECT * FROM audit_events WHERE tenant = ? ORDER BY seq DESC LIMIT ?",
                    (tenant, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_events ORDER BY seq DESC LIMIT ?",
                    (limit,),
                ).fetchall()

        entries = [
            AuditEntry(
                seq=int(r["seq"]),
                timestamp=str(r["timestamp"]),
                event_type=str(r["event_type"]),
                tenant=str(r["tenant"]),
                actor=str(r["actor"]),
                channel=str(r["channel"]),
                correlation_id=str(r["correlation_id"]),
                payload=json.loads(str(r["payload_json"])),
                prev_hash=str(r["prev_hash"]),
                entry_hash=str(r["entry_hash"]),
            )
            for r in reversed(rows)
        ]
        return entries

    def verify_chain(self) -> AuditVerificationResult:
        """Verify continuity and SHA-256 integrity across the entire audit log."""
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()

        expected_prev = GENESIS_HASH
        expected_seq = 1
        for row in rows:
            seq = int(row["seq"])
            if seq != expected_seq:
                return AuditVerificationResult(
                    valid=False,
                    checked_entries=expected_seq - 1,
                    broken_at_seq=seq,
                    reason=(
                        f"Sequence gap or deletion detected: expected seq {expected_seq}, "
                        f"found {seq}"
                    ),
                )
            if str(row["prev_hash"]) != expected_prev:
                return AuditVerificationResult(
                    valid=False,
                    checked_entries=expected_seq - 1,
                    broken_at_seq=seq,
                    reason=f"prev_hash mismatch at seq {seq}",
                )
            recomputed = _compute_entry_hash(
                seq=seq,
                timestamp=str(row["timestamp"]),
                event_type=str(row["event_type"]),
                tenant=str(row["tenant"]),
                actor=str(row["actor"]),
                channel=str(row["channel"]),
                correlation_id=str(row["correlation_id"]),
                payload_json=str(row["payload_json"]),
                prev_hash=str(row["prev_hash"]),
            )
            if recomputed != str(row["entry_hash"]):
                return AuditVerificationResult(
                    valid=False,
                    checked_entries=expected_seq - 1,
                    broken_at_seq=seq,
                    reason=f"entry_hash mismatch at seq {seq} (record modified)",
                )
            expected_prev = recomputed
            expected_seq += 1

        return AuditVerificationResult(
            valid=True,
            checked_entries=len(rows),
            broken_at_seq=None,
            reason="All audit records verified intact." if rows else "Audit log is empty (intact).",
        )
