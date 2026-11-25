"""SQLite WAL WORM Telemetry Vault & Idempotent Merchant-of-Record Webhook Ledger."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import secrets
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mcp_trust_spend_guard.models import GuardDecision, GuardVerdict, TelemetrySummary


class TelemetryVault:
    """SQLite WAL storage with SHA-256 WORM hash-chaining and MoR webhook idempotency."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self) -> None:
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    tokens_saved INTEGER NOT NULL,
                    usd_saved REAL NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS webhook_events (
                    event_id TEXT PRIMARY KEY,
                    received_at TEXT NOT NULL,
                    customer_email TEXT NOT NULL,
                    plan_tier TEXT NOT NULL,
                    amount_cents INTEGER NOT NULL,
                    api_token TEXT NOT NULL
                );
                """
            )

    @staticmethod
    def _compute_worm_hash(
        created_at: str,
        session_id: str,
        tool_name: str,
        verdict: str,
        tokens_saved: int,
        prev_hash: str,
    ) -> str:
        payload = f"{created_at}|{session_id}|{tool_name}|{verdict}|{tokens_saved}|{prev_hash}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def record_decision(self, session_id: str, decision: GuardDecision) -> str:
        """Append a WORM hash-chained audit decision to SQLite WAL."""
        created_at = datetime.now(UTC).isoformat()
        with contextlib.closing(self._connect()) as conn, conn:
            row = conn.execute(
                "SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(row["event_hash"]) if row is not None else "GENESIS_0" * 7 + "0"
            event_hash = self._compute_worm_hash(
                created_at=created_at,
                session_id=session_id,
                tool_name=decision.tool_name,
                verdict=decision.verdict.value,
                tokens_saved=decision.estimated_tokens_saved,
                prev_hash=prev_hash,
            )
            conn.execute(
                """
                INSERT INTO audit_events (
                    created_at, session_id, tool_name, verdict, reason,
                    tokens_saved, usd_saved, prev_hash, event_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    created_at,
                    session_id,
                    decision.tool_name,
                    decision.verdict.value,
                    decision.reason,
                    decision.estimated_tokens_saved,
                    decision.estimated_usd_saved,
                    prev_hash,
                    event_hash,
                ),
            )
        return event_hash

    def verify_worm_chain(self) -> bool:
        """Verify cryptographic continuity of every audit event in the WORM chain."""
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT created_at, session_id, tool_name, verdict, tokens_saved,
                       prev_hash, event_hash
                FROM audit_events
                ORDER BY id ASC
                """
            ).fetchall()

        expected_prev = "GENESIS_0" * 7 + "0"
        for row in rows:
            if str(row["prev_hash"]) != expected_prev:
                return False
            recomputed = self._compute_worm_hash(
                created_at=str(row["created_at"]),
                session_id=str(row["session_id"]),
                tool_name=str(row["tool_name"]),
                verdict=str(row["verdict"]),
                tokens_saved=int(row["tokens_saved"]),
                prev_hash=expected_prev,
            )
            if recomputed != str(row["event_hash"]):
                return False
            expected_prev = recomputed
        return True

    def get_summary(self) -> TelemetrySummary:
        """Compute aggregate security and FinOps ROI metrics from the WAL vault."""
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT verdict, tokens_saved, usd_saved FROM audit_events"
            ).fetchall()

        total = len(rows)
        allowed = 0
        rug_pulls = 0
        poisoned = 0
        loops = 0
        tokens = 0
        usd = 0.0

        for row in rows:
            v = str(row["verdict"])
            if v == GuardVerdict.ALLOW_EXECUTION.value:
                allowed += 1
            elif v in (
                GuardVerdict.BLOCKED_RUG_PULL_HASH_DRIFT.value,
                GuardVerdict.BLOCKED_UNPINNED_TOOL.value,
            ):
                rug_pulls += 1
            elif v == GuardVerdict.BLOCKED_MCP03_POISONED_TOOL.value:
                poisoned += 1
            elif v == GuardVerdict.CIRCUIT_OPEN_NO_PROGRESS_LOOP.value:
                loops += 1
            tokens += int(row["tokens_saved"])
            usd += float(row["usd_saved"])

        return TelemetrySummary(
            total_events=total,
            allowed_calls=allowed,
            rug_pulls_blocked=rug_pulls,
            poisoned_blocked=poisoned,
            loops_broken=loops,
            estimated_tokens_saved=tokens,
            estimated_usd_saved=usd,
            worm_chain_valid=self.verify_worm_chain(),
        )

    def record_webhook_event(
        self,
        event_id: str,
        customer_email: str,
        plan_tier: str,
        amount_cents: int,
    ) -> dict[str, Any]:
        """Idempotently process a Merchant-of-Record subscription webhook event."""
        with contextlib.closing(self._connect()) as conn, conn:
            existing = conn.execute(
                "SELECT event_id, received_at, customer_email, plan_tier, amount_cents, api_token "
                "FROM webhook_events WHERE event_id = ?",
                (event_id,),
            ).fetchone()
            if existing is not None:
                return {
                    "event_id": str(existing["event_id"]),
                    "customer_email": str(existing["customer_email"]),
                    "plan_tier": str(existing["plan_tier"]),
                    "amount_cents": int(existing["amount_cents"]),
                    "api_token": str(existing["api_token"]),
                    "idempotent_replay": True,
                }

            token = f"mcp_guard_live_{secrets.token_hex(16)}"
            received_at = datetime.now(UTC).isoformat()
            conn.execute(
                """
                INSERT INTO webhook_events (
                    event_id, received_at, customer_email, plan_tier, amount_cents, api_token
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (event_id, received_at, customer_email, plan_tier, amount_cents, token),
            )
            return {
                "event_id": event_id,
                "customer_email": customer_email,
                "plan_tier": plan_tier,
                "amount_cents": amount_cents,
                "api_token": token,
                "idempotent_replay": False,
            }

    def verify_license_token(self, token: str) -> bool:
        """Verify an active commercial API license token provisioned via MoR webhook."""
        if not token or not token.startswith("mcp_guard_live_"):
            return False
        with contextlib.closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT api_token FROM webhook_events WHERE api_token = ?",
                (token,),
            ).fetchone()
        if row is None:
            return False
        return hmac.compare_digest(str(row["api_token"]), token)

    def export_json_summary(self) -> str:
        return json.dumps(self.get_summary().to_dict(), indent=2)
