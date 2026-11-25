"""Domain models and value objects for Enterprise MCP Trust & Runaway Spend Guard."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class FindingSeverity(StrEnum):
    """Severity levels aligned with OWASP MCP Top 10 (MCP03:2025) and SARIF 2.1.0."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    def to_sarif_level(self) -> str:
        if self in (FindingSeverity.CRITICAL, FindingSeverity.HIGH):
            return "error"
        if self == FindingSeverity.MEDIUM:
            return "warning"
        return "note"


class GuardVerdict(StrEnum):
    """Deterministic L7 proxy verdicts for MCP tool verification and execution."""

    ALLOW_EXECUTION = "ALLOW_EXECUTION"
    BLOCKED_RUG_PULL_HASH_DRIFT = "BLOCKED_RUG_PULL_HASH_DRIFT"
    BLOCKED_UNPINNED_TOOL = "BLOCKED_UNPINNED_TOOL"
    BLOCKED_MCP03_POISONED_TOOL = "BLOCKED_MCP03_POISONED_TOOL"
    CIRCUIT_OPEN_NO_PROGRESS_LOOP = "CIRCUIT_OPEN_NO_PROGRESS_LOOP"


@dataclass(frozen=True, slots=True)
class SecurityFinding:
    """Single static or runtime OWASP MCP03 security finding."""

    rule_id: str
    severity: FindingSeverity
    target: str
    message: str
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "target": self.target,
            "message": self.message,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


@dataclass(frozen=True, slots=True)
class ScanReport:
    """Aggregated OWASP MCP03 scan report with SARIF v2.1.0 export support."""

    status: str
    tools_scanned: int
    servers_scanned: int
    findings: tuple[SecurityFinding, ...]

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == FindingSeverity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == FindingSeverity.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == FindingSeverity.MEDIUM)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "tools_scanned": self.tools_scanned,
            "servers_scanned": self.servers_scanned,
            "total_findings": len(self.findings),
            "critical_count": self.critical_count,
            "high_count": self.high_count,
            "medium_count": self.medium_count,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_sarif(self) -> dict[str, Any]:
        """Export findings in GitHub Code Scanning SARIF v2.1.0 format."""
        rules_seen: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []

        for finding in self.findings:
            if finding.rule_id not in rules_seen:
                rules_seen[finding.rule_id] = {
                    "id": finding.rule_id,
                    "name": finding.rule_id,
                    "shortDescription": {"text": finding.message},
                    "help": {"text": finding.remediation},
                    "defaultConfiguration": {"level": finding.severity.to_sarif_level()},
                }
            results.append(
                {
                    "ruleId": finding.rule_id,
                    "level": finding.severity.to_sarif_level(),
                    "message": {
                        "text": f"{finding.message} (evidence: {finding.evidence})"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": finding.target},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                }
            )

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "mcp-trust-spend-guard",
                            "version": "1.0.0",
                            "informationUri": "https://github.com/skupriienko/mcp-trust-spend-guard",
                            "rules": list(rules_seen.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


@dataclass(frozen=True, slots=True)
class LockfileEntry:
    """Single pinned MCP tool schema entry inside mcp-lock.json."""

    name: str
    sha256: str
    description_length: int
    required_fields: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "sha256": self.sha256,
            "description_length": self.description_length,
            "required_fields": list(self.required_fields),
        }


@dataclass(frozen=True, slots=True)
class McpLockfile:
    """Cryptographic SHA-256 lockfile representation for MCP tool definitions."""

    schema_version: str
    server_name: str
    created_at: str
    tools: dict[str, LockfileEntry] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "server_name": self.server_name,
            "created_at": self.created_at,
            "tools": {k: v.to_dict() for k, v in sorted(self.tools.items())},
        }


@dataclass(frozen=True, slots=True)
class GuardDecision:
    """Deterministic L7 proxy decision for a tool verification or execution request."""

    verdict: GuardVerdict
    tool_name: str
    reason: str
    expected_sha256: str | None = None
    actual_sha256: str | None = None
    call_signature: str | None = None
    consecutive_identical_calls: int = 0
    estimated_tokens_saved: int = 0
    estimated_usd_saved: float = 0.0
    jsonrpc_error: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict.value,
            "tool_name": self.tool_name,
            "reason": self.reason,
            "expected_sha256": self.expected_sha256,
            "actual_sha256": self.actual_sha256,
            "call_signature": self.call_signature,
            "consecutive_identical_calls": self.consecutive_identical_calls,
            "estimated_tokens_saved": self.estimated_tokens_saved,
            "estimated_usd_saved": round(self.estimated_usd_saved, 4),
            "jsonrpc_error": self.jsonrpc_error,
        }


@dataclass(frozen=True, slots=True)
class SanitizedStdioBatch:
    """Result of sanitizing an MCP STDIO stdout stream into JSON-RPC frames and stderr logs."""

    valid_jsonrpc_frames: tuple[dict[str, Any], ...]
    diverted_stderr_lines: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid_count": len(self.valid_jsonrpc_frames),
            "diverted_count": len(self.diverted_stderr_lines),
            "valid_jsonrpc_frames": list(self.valid_jsonrpc_frames),
            "diverted_stderr_lines": list(self.diverted_stderr_lines),
        }


@dataclass(frozen=True, slots=True)
class TelemetrySummary:
    """Aggregated SQLite WAL telemetry & FinOps savings ledger."""

    total_events: int
    allowed_calls: int
    rug_pulls_blocked: int
    poisoned_blocked: int
    loops_broken: int
    estimated_tokens_saved: int
    estimated_usd_saved: float
    worm_chain_valid: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_events": self.total_events,
            "allowed_calls": self.allowed_calls,
            "rug_pulls_blocked": self.rug_pulls_blocked,
            "poisoned_blocked": self.poisoned_blocked,
            "loops_broken": self.loops_broken,
            "estimated_tokens_saved": self.estimated_tokens_saved,
            "estimated_usd_saved": round(self.estimated_usd_saved, 4),
            "worm_chain_valid": self.worm_chain_valid,
        }
