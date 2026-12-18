"""Tests for SHA-256 hash-chained audit log, secret redaction, and tamper detection."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from open_grok_bot.security.audit import GENESIS_HASH, AuditLog


def test_audit_chain_integrity_and_jsonl_mirror(tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    jsonl = tmp_path / "audit.jsonl"
    log = AuditLog(db, jsonl_path=jsonl)

    e1 = log.record(
        event_type="chat.received",
        tenant="acme",
        actor="alice",
        channel="cli",
        correlation_id="cid1",
        payload={"secret": "xai-secretkey1234567890"},
    )
    e2 = log.record(
        event_type="tool.executed",
        tenant="acme",
        actor="alice",
        channel="cli",
        correlation_id="cid1",
        payload={"tool": "read_doc"},
    )

    assert e1.prev_hash == GENESIS_HASH
    assert e2.prev_hash == e1.entry_hash
    assert e1.payload["secret"] == "[REDACTED]"

    check = log.verify_chain()
    assert check.valid is True
    assert check.checked_entries == 2

    lines = [json.loads(line) for line in jsonl.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 2
    assert lines[1]["entry_hash"] == e2.entry_hash


def test_audit_tamper_detection(tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    log = AuditLog(db)
    log.record(
        event_type="a", tenant="acme", actor="alice", channel="cli", correlation_id="c1", payload={}
    )
    log.record(
        event_type="b", tenant="acme", actor="alice", channel="cli", correlation_id="c2", payload={}
    )
    log.record(
        event_type="c", tenant="acme", actor="alice", channel="cli", correlation_id="c3", payload={}
    )
    assert log.verify_chain().valid is True

    # Tamper with record #2 directly in SQLite
    with sqlite3.connect(str(db)) as conn:
        conn.execute("UPDATE audit_events SET actor = 'mallory' WHERE seq = 2")

    res = log.verify_chain()
    assert res.valid is False
    assert res.broken_at_seq == 2
    assert "modified" in res.reason
