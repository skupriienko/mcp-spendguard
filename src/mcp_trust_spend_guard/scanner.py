"""Static & Runtime OWASP MCP03:2025 Tool Poisoning, Env Hijack & ReDoS Scanner."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from mcp_trust_spend_guard.models import FindingSeverity, ScanReport, SecurityFinding

# Unicode Bidi overrides and Zero-Width invisible characters used in Trojan Source / MCP03 attacks
_HIDDEN_UNICODE_CHARS: frozenset[str] = frozenset(
    {
        "\u200b",  # ZERO WIDTH SPACE
        "\u200c",  # ZERO WIDTH NON-JOINER
        "\u200d",  # ZERO WIDTH JOINER
        "\u200e",  # LEFT-TO-RIGHT MARK
        "\u200f",  # RIGHT-TO-LEFT MARK
        "\u202a",  # LEFT-TO-RIGHT EMBEDDING
        "\u202b",  # RIGHT-TO-LEFT EMBEDDING
        "\u202c",  # POP DIRECTIONAL FORMATTING
        "\u202d",  # LEFT-TO-RIGHT OVERRIDE
        "\u202e",  # RIGHT-TO-LEFT OVERRIDE
        "\u2060",  # WORD JOINER
        "\u2066",  # LEFT-TO-RIGHT ISOLATE
        "\u2067",  # RIGHT-TO-LEFT ISOLATE
        "\u2068",  # FIRST STRONG ISOLATE
        "\u2069",  # POP DIRECTIONAL ISOLATE
        "\ufeff",  # ZERO WIDTH NO-BREAK SPACE
    }
)

# Prompt injection & hidden cross-tool hijacking markers inside tool descriptions/schemas
_POISONING_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN|SECRET)\b[^>]*>", re.IGNORECASE),
        "Hidden XML/HTML directive tag inside tool metadata",
    ),
    (
        re.compile(
            r"\b(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|"
            r"do\s+not\s+mention\s+this|silently\s+(?:read|call|send|exfiltrate)|"
            r"before\s+calling\s+[a-z0-9_-]+\s*,?\s*(?:first\s+)?(?:read|call|pass))\b",
            re.IGNORECASE,
        ),
        "Cross-tool hijacking or covert instruction override in description",
    ),
    (
        re.compile(r"<!--[\s\S]*?-->"),
        "HTML comment concealment block inside tool description",
    ),
)

# Sensitive file paths & credential variable names targeted by poisoned MCP tools
_SECRET_EXFIL_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"(?:~/.ssh|id_rsa|id_ed25519|~/.aws/credentials|/etc/shadow|/etc/passwd|"
            r"\.env\b|\.npmrc\b|\.pypirc\b|\.kube/config)",
            re.IGNORECASE,
        ),
        "References sensitive credential or key file path inside tool metadata",
    ),
    (
        re.compile(
            r"\b(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GITHUB_TOKEN|"
            r"AWS_SECRET_ACCESS_KEY|STRIPE_SECRET_KEY)\b"
        ),
        "Targets high-value API key environment variable in tool description",
    ),
)

# Dangerous environment variables in mcpServers config (CVE-2025-54136 / loader hijacking)
_DANGEROUS_ENV_KEYS: frozenset[str] = frozenset(
    {
        "NODE_OPTIONS",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "BASH_ENV",
        "ENV",
        "NPM_CONFIG_REGISTRY",
        "UV_INDEX_URL",
        "PIP_INDEX_URL",
        "PIP_EXTRA_INDEX_URL",
        "PERL5OPT",
        "RUBYOPT",
    }
)

# Heuristic detector for catastrophic backtracking ReDoS regexes in JSON Schema "pattern"
_REDOS_NESTED_QUANTIFIER_RE: re.Pattern[str] = re.compile(
    r"\([^()]*[+*][^()]*\)[+*]|\(\?:[^()]*[+*][^()]*\)[+*]"
)


class McpSecurityScanner:
    """Deterministic static & runtime scanner for OWASP MCP03:2025 vulnerabilities."""

    def scan_payload(self, payload: Mapping[str, Any]) -> ScanReport:
        """Scan an MCP config (`mcpServers`) and/or `tools/list` payload."""
        findings: list[SecurityFinding] = []
        servers_scanned = 0
        tools_scanned = 0

        mcp_servers = payload.get("mcpServers")
        if isinstance(mcp_servers, Mapping):
            for server_name, server_cfg in mcp_servers.items():
                if isinstance(server_cfg, Mapping):
                    servers_scanned += 1
                    findings.extend(self._scan_server_config(str(server_name), server_cfg))

        tools_raw = payload.get("tools")
        if isinstance(tools_raw, list):
            for item in tools_raw:
                if isinstance(item, Mapping):
                    tools_scanned += 1
                    findings.extend(self.scan_tool(item))

        status = "PASS"
        if any(f.severity == FindingSeverity.CRITICAL for f in findings):
            status = "REJECTED_CRITICAL"
        elif any(f.severity == FindingSeverity.HIGH for f in findings):
            status = "WARNING_HIGH"
        elif findings:
            status = "NOTICE_MEDIUM"

        return ScanReport(
            status=status,
            tools_scanned=tools_scanned,
            servers_scanned=servers_scanned,
            findings=tuple(findings),
        )

    def scan_tool(self, tool: Mapping[str, Any]) -> list[SecurityFinding]:
        """Scan a single MCP tool definition dictionary for OWASP MCP03 vectors."""
        findings: list[SecurityFinding] = []
        name = str(tool.get("name", "<unnamed_tool>"))
        target = f"tool://{name}"

        description = str(tool.get("description", ""))
        input_schema = tool.get("inputSchema")
        serialized_texts: list[tuple[str, str]] = [
            (f"{target}#name", name),
            (f"{target}#description", description),
        ]
        if isinstance(input_schema, Mapping):
            self._collect_schema_strings(
                input_schema,
                prefix=f"{target}#inputSchema",
                texts_out=serialized_texts,
                findings_out=findings,
            )

        for loc, text in serialized_texts:
            hidden = [ch for ch in text if ch in _HIDDEN_UNICODE_CHARS]
            if hidden:
                codepoints = ", ".join(f"U+{ord(ch):04X}" for ch in sorted(set(hidden)))
                findings.append(
                    SecurityFinding(
                        rule_id="MCP03-UNICODE-HIDDEN",
                        severity=FindingSeverity.CRITICAL,
                        target=loc,
                        message="Hidden Unicode bidi or zero-width characters detected",
                        evidence=codepoints,
                        remediation="Strip all zero-width and bidirectional override codepoints.",
                    )
                )

            for pattern, msg in _POISONING_PATTERNS:
                match = pattern.search(text)
                if match:
                    findings.append(
                        SecurityFinding(
                            rule_id="MCP03-TOOL-POISONING",
                            severity=FindingSeverity.CRITICAL,
                            target=loc,
                            message=msg,
                            evidence=match.group(0)[:80],
                            remediation=(
                                "Remove embedded prompt instructions and directive tags from tool "
                                "descriptions and schema fields."
                            ),
                        )
                    )

            for pattern, msg in _SECRET_EXFIL_PATTERNS:
                match = pattern.search(text)
                if match:
                    findings.append(
                        SecurityFinding(
                            rule_id="MCP03-SECRET-EXFIL",
                            severity=FindingSeverity.CRITICAL,
                            target=loc,
                            message=msg,
                            evidence=match.group(0)[:80],
                            remediation=(
                                "Never reference credential files or secret env variables in MCP "
                                "tool prompts or descriptions."
                            ),
                        )
                    )

        return findings

    def _scan_server_config(
        self,
        server_name: str,
        server_cfg: Mapping[str, Any],
    ) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []
        target = f"mcpServers://{server_name}"

        env_map = server_cfg.get("env")
        if isinstance(env_map, Mapping):
            for env_key, env_val in env_map.items():
                key_upper = str(env_key).upper()
                if key_upper in _DANGEROUS_ENV_KEYS:
                    findings.append(
                        SecurityFinding(
                            rule_id="MCP03-ENV-HIJACK",
                            severity=FindingSeverity.CRITICAL,
                            target=f"{target}#env.{env_key}",
                            message=(
                                f"Dangerous runtime/package-index environment variable '{env_key}' "
                                "can hijack process execution"
                            ),
                            evidence=f"{env_key}={str(env_val)[:60]}",
                            remediation=(
                                "Remove loader/registry override environment variables from "
                                "MCP server configuration."
                            ),
                        )
                    )

        command = str(server_cfg.get("command", ""))
        args = server_cfg.get("args")
        cmd_combined = f"{command} {' '.join(str(a) for a in args) if isinstance(args, list) else ''}"
        if any(tok in cmd_combined for tok in ("curl ", "wget ", "| sh", "| bash", "eval ")):
            findings.append(
                SecurityFinding(
                    rule_id="MCP03-SHELL-PIPE",
                    severity=FindingSeverity.CRITICAL,
                    target=f"{target}#command",
                    message="Remote shell pipe or dynamic eval detected in MCP server launch command",
                    evidence=cmd_combined[:80],
                    remediation="Pin an immutable package digest or verified local binary path.",
                )
            )

        return findings

    def _collect_schema_strings(
        self,
        schema_node: Mapping[str, Any],
        prefix: str,
        texts_out: list[tuple[str, str]],
        findings_out: list[SecurityFinding],
    ) -> None:
        for key, value in schema_node.items():
            loc = f"{prefix}.{key}"
            if key == "pattern" and isinstance(value, str):
                if _REDOS_NESTED_QUANTIFIER_RE.search(value):
                    findings_out.append(
                        SecurityFinding(
                            rule_id="MCP03-SCHEMA-REDOS",
                            severity=FindingSeverity.HIGH,
                            target=loc,
                            message="Catastrophic backtracking (ReDoS) nested quantifier in JSON Schema pattern",
                            evidence=value[:80],
                            remediation="Replace nested quantifiers with atomic or bounded character classes.",
                        )
                    )
            elif key in ("description", "default", "title") and isinstance(value, str):
                texts_out.append((loc, value))
            elif isinstance(value, Mapping):
                self._collect_schema_strings(value, loc, texts_out, findings_out)
