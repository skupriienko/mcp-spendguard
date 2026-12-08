"""Enterprise MCP Trust & Runaway Spend Guard (`mcp-spendguard`).

Deterministic L7 MCP Proxy, SHA-256 Schema Lockfile (`mcp-lock.json`),
OWASP MCP03:2025 Anti-Poisoning Scanner, STDIO Sanitizer, and
No-Progress Token-Loop Circuit Breaker.
"""

from mcp_spendguard.models import (
    FindingSeverity,
    GuardDecision,
    GuardVerdict,
    LockfileEntry,
    McpLockfile,
    SanitizedStdioBatch,
    ScanReport,
    SecurityFinding,
    TelemetrySummary,
)
from mcp_spendguard.proxy import (
    LockfileManager,
    McpGuardGateway,
    NoProgressCircuitBreaker,
    StdioSanitizer,
    canonicalize_tool_schema,
)
from mcp_spendguard.scanner import McpSecurityScanner
from mcp_spendguard.storage import TelemetryVault

__version__ = "1.0.1"

__all__ = [
    "FindingSeverity",
    "GuardDecision",
    "GuardVerdict",
    "LockfileEntry",
    "LockfileManager",
    "McpGuardGateway",
    "McpLockfile",
    "McpSecurityScanner",
    "NoProgressCircuitBreaker",
    "SanitizedStdioBatch",
    "ScanReport",
    "SecurityFinding",
    "StdioSanitizer",
    "TelemetrySummary",
    "TelemetryVault",
    "__version__",
    "canonicalize_tool_schema",
]
