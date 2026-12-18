"""SQLite-backed human-in-the-loop approval engine with TTL and separation of duties."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel

ApprovalStatus = Literal["pending", "approved", "denied", "expired", "executed"]


class ApprovalError(Exception):
    """Raised on invalid approval state transitions or policy violations."""


class ApprovalRequest(BaseModel):
    """Persistent approval record for a gated tool invocation."""

    id: str
    tenant: str
    channel: str
    thread_id: str
    requester_id: str
    tool_name: str
    arguments: dict[str, Any]
    risk_tier: str
    status: ApprovalStatus
    created_at: str
    expires_at: str
    decided_by: str | None = None
    decided_at: str | None = None
    decision_reason: str | None = None
    execution_output: str | None = None


class ApprovalStore:
    """Thread-safe SQLite store for tool approval requests."""

    def __init__(self, db_path: Path, default_ttl_seconds: int = 900) -> None:
        self.db_path = db_path
        self.default_ttl_seconds = default_ttl_seconds
        self._lock = threading.Lock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS approvals (
                    id TEXT PRIMARY KEY,
                    tenant TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    thread_id TEXT NOT NULL,
                    requester_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    arguments_json TEXT NOT NULL,
                    risk_tier TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    decided_by TEXT,
                    decided_at TEXT,
                    decision_reason TEXT,
                    execution_output TEXT
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_approvals_tenant_status "
                "ON approvals (tenant, status)"
            )

    @staticmethod
    def _row_to_model(row: sqlite3.Row) -> ApprovalRequest:
        return ApprovalRequest(
            id=str(row["id"]),
            tenant=str(row["tenant"]),
            channel=str(row["channel"]),
            thread_id=str(row["thread_id"]),
            requester_id=str(row["requester_id"]),
            tool_name=str(row["tool_name"]),
            arguments=json.loads(str(row["arguments_json"])),
            risk_tier=str(row["risk_tier"]),
            status=row["status"],
            created_at=str(row["created_at"]),
            expires_at=str(row["expires_at"]),
            decided_by=row["decided_by"],
            decided_at=row["decided_at"],
            decision_reason=row["decision_reason"],
            execution_output=row["execution_output"],
        )

    def _expire_if_needed(self, conn: sqlite3.Connection, now: datetime) -> None:
        conn.execute(
            """
            UPDATE approvals
            SET status = 'expired'
            WHERE status = 'pending' AND expires_at <= ?
            """,
            (now.isoformat(),),
        )

    def create_request(
        self,
        *,
        tenant: str,
        channel: str,
        thread_id: str,
        requester_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        risk_tier: str,
        ttl_seconds: int | None = None,
    ) -> ApprovalRequest:
        """Create and persist a new pending approval request."""
        now = datetime.now(tz=UTC)
        ttl = self.default_ttl_seconds if ttl_seconds is None else ttl_seconds
        expires = now + timedelta(seconds=ttl)
        req_id = f"apr_{uuid.uuid4().hex[:12]}"
        args_json = json.dumps(arguments, sort_keys=True, ensure_ascii=False, default=str)

        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO approvals (
                    id, tenant, channel, thread_id, requester_id, tool_name,
                    arguments_json, risk_tier, status, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (
                    req_id,
                    tenant,
                    channel,
                    thread_id,
                    requester_id,
                    tool_name,
                    args_json,
                    risk_tier,
                    now.isoformat(),
                    expires.isoformat(),
                ),
            )
            row = conn.execute("SELECT * FROM approvals WHERE id = ?", (req_id,)).fetchone()
            assert row is not None
            return self._row_to_model(row)

    def get(self, approval_id: str, *, tenant: str | None = None) -> ApprovalRequest | None:
        """Retrieve an approval request by ID (enforcing optional tenant scope)."""
        now = datetime.now(tz=UTC)
        with self._lock, self._connect() as conn:
            self._expire_if_needed(conn, now)
            if tenant is not None:
                row = conn.execute(
                    "SELECT * FROM approvals WHERE id = ? AND tenant = ?",
                    (approval_id, tenant),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM approvals WHERE id = ?",
                    (approval_id,),
                ).fetchone()
            return self._row_to_model(row) if row is not None else None

    def list_requests(
        self,
        *,
        tenant: str | None = None,
        status: ApprovalStatus | None = None,
        limit: int = 50,
    ) -> list[ApprovalRequest]:
        """List approval requests filtered by tenant and/or status."""
        now = datetime.now(tz=UTC)
        with self._lock, self._connect() as conn:
            self._expire_if_needed(conn, now)
            if tenant is not None and status is not None:
                rows = conn.execute(
                    "SELECT * FROM approvals WHERE tenant = ? AND status = ? "
                    "ORDER BY created_at DESC LIMIT ?",
                    (tenant, status, limit),
                ).fetchall()
            elif tenant is not None:
                rows = conn.execute(
                    "SELECT * FROM approvals WHERE tenant = ? ORDER BY created_at DESC LIMIT ?",
                    (tenant, limit),
                ).fetchall()
            elif status is not None:
                rows = conn.execute(
                    "SELECT * FROM approvals WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM approvals ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [self._row_to_model(r) for r in rows]

    def approve(
        self,
        approval_id: str,
        approver_id: str,
        *,
        tenant: str | None = None,
        reason: str = "",
        enforce_sod: bool = True,
    ) -> tuple[ApprovalRequest, bool]:
        """Approve a pending request. Returns (request, newly_approved) for idempotency."""
        now = datetime.now(tz=UTC)
        with self._lock, self._connect() as conn:
            self._expire_if_needed(conn, now)
            if tenant is not None:
                row = conn.execute(
                    "SELECT * FROM approvals WHERE id = ? AND tenant = ?",
                    (approval_id, tenant),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM approvals WHERE id = ?",
                    (approval_id,),
                ).fetchone()
            if row is None:
                raise ApprovalError(f"Approval request {approval_id!r} not found")

            req = self._row_to_model(row)
            if req.status in {"approved", "executed"} and req.decided_by == approver_id:
                return req, False
            if req.status == "expired":
                raise ApprovalError(f"Approval request {approval_id!r} has expired")
            if req.status != "pending":
                raise ApprovalError(
                    f"Approval request {approval_id!r} cannot be approved from state {req.status!r}"
                )
            if enforce_sod and approver_id == req.requester_id:
                raise ApprovalError(
                    "Separation of duties violation: requester cannot approve their own request"
                )

            conn.execute(
                """
                UPDATE approvals
                SET status = 'approved', decided_by = ?, decided_at = ?, decision_reason = ?
                WHERE id = ?
                """,
                (approver_id, now.isoformat(), reason, approval_id),
            )
            updated = conn.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
            assert updated is not None
            return self._row_to_model(updated), True

    def deny(
        self,
        approval_id: str,
        approver_id: str,
        *,
        tenant: str | None = None,
        reason: str = "",
    ) -> tuple[ApprovalRequest, bool]:
        """Deny a pending request. Returns (request, newly_denied) for idempotency."""
        now = datetime.now(tz=UTC)
        with self._lock, self._connect() as conn:
            self._expire_if_needed(conn, now)
            if tenant is not None:
                row = conn.execute(
                    "SELECT * FROM approvals WHERE id = ? AND tenant = ?",
                    (approval_id, tenant),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM approvals WHERE id = ?",
                    (approval_id,),
                ).fetchone()
            if row is None:
                raise ApprovalError(f"Approval request {approval_id!r} not found")

            req = self._row_to_model(row)
            if req.status == "denied":
                return req, False
            if req.status == "expired":
                raise ApprovalError(f"Approval request {approval_id!r} has expired")
            if req.status != "pending":
                raise ApprovalError(
                    f"Approval request {approval_id!r} cannot be denied from state {req.status!r}"
                )

            conn.execute(
                """
                UPDATE approvals
                SET status = 'denied', decided_by = ?, decided_at = ?, decision_reason = ?
                WHERE id = ?
                """,
                (approver_id, now.isoformat(), reason, approval_id),
            )
            updated = conn.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
            assert updated is not None
            return self._row_to_model(updated), True

    def mark_executed(self, approval_id: str, output: str) -> ApprovalRequest:
        """Record execution output and transition an approved request to executed."""
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE approvals
                SET status = 'executed', execution_output = ?
                WHERE id = ?
                """,
                (output, approval_id),
            )
            row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            if row is None:
                raise ApprovalError(f"Approval request {approval_id!r} not found")
            return self._row_to_model(row)
