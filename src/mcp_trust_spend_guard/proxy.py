"""Cryptographic SHA-256 Schema Lockfile, STDIO Sanitizer & No-Progress Circuit Breaker."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mcp_trust_spend_guard.models import (
    FindingSeverity,
    GuardDecision,
    GuardVerdict,
    LockfileEntry,
    McpLockfile,
    SanitizedStdioBatch,
)
from mcp_trust_spend_guard.scanner import McpSecurityScanner
from mcp_trust_spend_guard.storage import TelemetryVault

MAX_FRAME_BYTES: int = 1_048_576  # 1 MiB ceiling per JSON-RPC STDIO line


def canonicalize_tool_schema(tool: Mapping[str, Any]) -> str:
    """Compute a deterministic SHA-256 hex digest over canonicalized MCP tool metadata."""
    canonical_obj = {
        "name": str(tool.get("name", "")),
        "description": str(tool.get("description", "")),
        "inputSchema": tool.get("inputSchema", {}),
        "annotations": tool.get("annotations", {}),
    }
    serialized = json.dumps(canonical_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


class LockfileManager:
    """Manages deterministic `mcp-lock.json` generation, persistence, and verification."""

    def __init__(self, scanner: McpSecurityScanner | None = None) -> None:
        self._scanner = scanner or McpSecurityScanner()

    def create_lockfile(
        self,
        tools: Sequence[Mapping[str, Any]],
        server_name: str = "default-mcp-server",
    ) -> McpLockfile:
        entries: dict[str, LockfileEntry] = {}
        for tool in tools:
            name = str(tool.get("name", ""))
            if not name:
                continue
            digest = canonicalize_tool_schema(tool)
            desc = str(tool.get("description", ""))
            schema = tool.get("inputSchema")
            req_fields: tuple[str, ...] = ()
            if isinstance(schema, Mapping):
                req_raw = schema.get("required")
                if isinstance(req_raw, list):
                    req_fields = tuple(sorted(str(x) for x in req_raw))
            entries[name] = LockfileEntry(
                name=name,
                sha256=digest,
                description_length=len(desc),
                required_fields=req_fields,
            )

        return McpLockfile(
            schema_version="1.0",
            server_name=server_name,
            created_at=datetime.now(UTC).isoformat(),
            tools=entries,
        )

    def save_lockfile(self, lockfile: McpLockfile, path: Path) -> None:
        path.write_text(json.dumps(lockfile.to_dict(), indent=2) + "\n", encoding="utf-8")

    def load_lockfile(self, path: Path) -> McpLockfile:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return self.from_dict(raw)

    def from_dict(self, raw: Mapping[str, Any]) -> McpLockfile:
        tools_map: dict[str, LockfileEntry] = {}
        tools_raw = raw.get("tools", {})
        if isinstance(tools_raw, Mapping):
            for t_name, meta in tools_raw.items():
                if isinstance(meta, Mapping):
                    req = meta.get("required_fields", [])
                    tools_map[str(t_name)] = LockfileEntry(
                        name=str(meta.get("name", t_name)),
                        sha256=str(meta.get("sha256", "")),
                        description_length=int(meta.get("description_length", 0)),
                        required_fields=tuple(str(x) for x in req) if isinstance(req, list) else (),
                    )
        return McpLockfile(
            schema_version=str(raw.get("schema_version", "1.0")),
            server_name=str(raw.get("server_name", "default-mcp-server")),
            created_at=str(raw.get("created_at", "")),
            tools=tools_map,
        )

    def verify_tool(self, lockfile: McpLockfile, tool: Mapping[str, Any]) -> GuardDecision:
        """Verify a single MCP tool definition against pinned hashes and OWASP MCP03 rules."""
        name = str(tool.get("name", ""))
        pinned = lockfile.tools.get(name)
        actual_sha = canonicalize_tool_schema(tool)
        if pinned is None:
            return GuardDecision(
                verdict=GuardVerdict.BLOCKED_UNPINNED_TOOL,
                tool_name=name,
                reason=f"Tool '{name}' is not present in pinned mcp-lock.json",
                expected_sha256=None,
                actual_sha256=actual_sha,
            )

        if pinned.sha256 != actual_sha:
            return GuardDecision(
                verdict=GuardVerdict.BLOCKED_RUG_PULL_HASH_DRIFT,
                tool_name=name,
                reason=f"Schema SHA-256 mismatch for tool '{name}' (rug-pull detected)",
                expected_sha256=pinned.sha256,
                actual_sha256=actual_sha,
            )

        findings = self._scanner.scan_tool(tool)
        if any(f.severity == FindingSeverity.CRITICAL for f in findings):
            first = findings[0]
            return GuardDecision(
                verdict=GuardVerdict.BLOCKED_MCP03_POISONED_TOOL,
                tool_name=name,
                reason=f"{first.rule_id}: {first.message}",
                expected_sha256=pinned.sha256,
                actual_sha256=actual_sha,
            )

        return GuardDecision(
            verdict=GuardVerdict.ALLOW_EXECUTION,
            tool_name=name,
            reason="Tool schema matches cryptographic lockfile pin",
            expected_sha256=pinned.sha256,
            actual_sha256=actual_sha,
        )


class NoProgressCircuitBreaker:
    """Markovian state counter that halts runaway MCP retry loops before burning millions of tokens."""

    def __init__(
        self,
        max_identical_calls: int = 3,
        projected_loop_turns_prevented: int = 250,
        avg_tokens_per_turn: int = 4500,
        usd_per_million_tokens: float = 15.0,
    ) -> None:
        if max_identical_calls < 2:
            raise ValueError("max_identical_calls must be >= 2")
        self.max_identical_calls = max_identical_calls
        self.projected_loop_turns_prevented = projected_loop_turns_prevented
        self.avg_tokens_per_turn = avg_tokens_per_turn
        self.usd_per_million_tokens = usd_per_million_tokens
        self._session_history: dict[str, list[str]] = {}

    @staticmethod
    def compute_call_signature(
        tool_name: str,
        args: Mapping[str, Any],
        error_code: str | None = None,
    ) -> str:
        payload = {
            "tool": tool_name,
            "args": args,
            "error": error_code or "NONE",
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def record_and_check(
        self,
        session_id: str,
        tool_name: str,
        args: Mapping[str, Any],
        error_code: str | None = None,
    ) -> GuardDecision:
        sig = self.compute_call_signature(tool_name=tool_name, args=args, error_code=error_code)
        history = self._session_history.setdefault(session_id, [])
        history.append(sig)
        if len(history) > 32:
            del history[:-32]

        consecutive = 0
        for item in reversed(history):
            if item == sig:
                consecutive += 1
            else:
                break

        if consecutive >= self.max_identical_calls:
            tokens_saved = self.projected_loop_turns_prevented * self.avg_tokens_per_turn
            usd_saved = (tokens_saved / 1_000_000.0) * self.usd_per_million_tokens
            jsonrpc_err: dict[str, Any] = {
                "jsonrpc": "2.0",
                "error": {
                    "code": -32099,
                    "message": (
                        f"CIRCUIT_OPEN_NO_PROGRESS_LOOP: Halted '{tool_name}' after "
                        f"{consecutive} identical invocations without state progress."
                    ),
                    "data": {
                        "tool_name": tool_name,
                        "call_signature": sig,
                        "consecutive_identical_calls": consecutive,
                        "estimated_tokens_saved": tokens_saved,
                        "estimated_usd_saved": round(usd_saved, 4),
                    },
                },
            }
            return GuardDecision(
                verdict=GuardVerdict.CIRCUIT_OPEN_NO_PROGRESS_LOOP,
                tool_name=tool_name,
                reason=(
                    f"Tripped No-Progress Circuit Breaker on call #{consecutive} "
                    f"for '{tool_name}'"
                ),
                call_signature=sig,
                consecutive_identical_calls=consecutive,
                estimated_tokens_saved=tokens_saved,
                estimated_usd_saved=usd_saved,
                jsonrpc_error=jsonrpc_err,
            )

        return GuardDecision(
            verdict=GuardVerdict.ALLOW_EXECUTION,
            tool_name=tool_name,
            reason="Call within normal state progression bounds",
            call_signature=sig,
            consecutive_identical_calls=consecutive,
        )


class StdioSanitizer:
    """Separates valid JSON-RPC 2.0 frames on stdout from non-JSON log pollution (gemini-cli#3928)."""

    def __init__(self, max_frame_bytes: int = MAX_FRAME_BYTES) -> None:
        self.max_frame_bytes = max_frame_bytes

    def sanitize_lines(self, lines: Sequence[str]) -> SanitizedStdioBatch:
        valid_frames: list[dict[str, Any]] = []
        diverted_stderr: list[str] = []

        for raw_line in lines:
            stripped = raw_line.strip()
            if not stripped:
                continue
            if len(stripped.encode("utf-8")) > self.max_frame_bytes:
                diverted_stderr.append(f"[STDIO_GUARD_OVERSIZED_FRAME] {stripped[:120]}...")
                continue
            if not stripped.startswith("{"):
                diverted_stderr.append(stripped)
                continue
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                diverted_stderr.append(stripped)
                continue

            if isinstance(parsed, dict) and parsed.get("jsonrpc") == "2.0":
                valid_frames.append(parsed)
            else:
                diverted_stderr.append(stripped)

        return SanitizedStdioBatch(
            valid_jsonrpc_frames=tuple(valid_frames),
            diverted_stderr_lines=tuple(diverted_stderr),
        )


class McpGuardGateway:
    """Unified L7 MCP Proxy Gateway combining Lockfile Pinning, OWASP MCP03 & Loop Circuit Breaker."""

    def __init__(
        self,
        lockfile: McpLockfile,
        lock_manager: LockfileManager | None = None,
        breaker: NoProgressCircuitBreaker | None = None,
        vault: TelemetryVault | None = None,
    ) -> None:
        self.lockfile = lockfile
        self.lock_manager = lock_manager or LockfileManager()
        self.breaker = breaker or NoProgressCircuitBreaker()
        self.vault = vault

    @classmethod
    def from_tools(
        cls,
        tools: Sequence[Mapping[str, Any]],
        server_name: str = "default-mcp-server",
        vault: TelemetryVault | None = None,
    ) -> McpGuardGateway:
        mgr = LockfileManager()
        lock = mgr.create_lockfile(tools, server_name=server_name)
        return cls(lockfile=lock, lock_manager=mgr, vault=vault)

    def evaluate_call(
        self,
        session_id: str,
        tool: Mapping[str, Any],
        args: Mapping[str, Any],
        error_code: str | None = None,
    ) -> GuardDecision:
        schema_decision = self.lock_manager.verify_tool(self.lockfile, tool)
        if schema_decision.verdict != GuardVerdict.ALLOW_EXECUTION:
            if self.vault is not None:
                self.vault.record_decision(session_id=session_id, decision=schema_decision)
            return schema_decision

        tool_name = str(tool.get("name", ""))
        loop_decision = self.breaker.record_and_check(
            session_id=session_id,
            tool_name=tool_name,
            args=args,
            error_code=error_code,
        )
        final_decision = GuardDecision(
            verdict=loop_decision.verdict,
            tool_name=tool_name,
            reason=loop_decision.reason,
            expected_sha256=schema_decision.expected_sha256,
            actual_sha256=schema_decision.actual_sha256,
            call_signature=loop_decision.call_signature,
            consecutive_identical_calls=loop_decision.consecutive_identical_calls,
            estimated_tokens_saved=loop_decision.estimated_tokens_saved,
            estimated_usd_saved=loop_decision.estimated_usd_saved,
            jsonrpc_error=loop_decision.jsonrpc_error,
        )
        if self.vault is not None:
            self.vault.record_decision(session_id=session_id, decision=final_decision)
        return final_decision
