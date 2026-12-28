# `mcp-spendguard` Technical Specification

## 1. Scope & Problem Statement

`mcp-spendguard` is a deterministic Layer-7 security proxy, schema lockfile verifier, and FinOps circuit breaker for Model Context Protocol (`MCP`) servers and `tools/list` / `tools/call` traffic. It enforces four runtime guarantees with zero LLM calls on the verification path:

1. **STDIO JSON-RPC 2.0 Stream Integrity** — Diverts non-JSON log noise and oversized frames (`> 1 MiB`) from `stdout` to `stderr`.
2. **OWASP MCP03:2025 Static & Runtime Screening** — Detects hidden Unicode, concealed prompt directives, credential exfiltration paths, loader/registry environment hijacking, remote shell pipes, and ReDoS schema patterns.
3. **Cryptographic Schema Pinning (`mcp-lock.json`)** — Canonicalizes `{name, description, inputSchema, annotations}` (`sort_keys=True`, compact separators) and pins `SHA-256` digests to block post-approval rug-pulls (`BLOCKED_RUG_PULL_HASH_DRIFT`) and dynamic shadow tools (`BLOCKED_UNPINNED_TOOL`).
4. **No-Progress Token-Loop Circuit Breaker** — Tracks `(tool_name, canonical_args, error_code)` per `session_id` (bounded 32-entry window) and trips on the `N`-th consecutive identical non-progressing call (default `max_identical_calls=3`), returning JSON-RPC error `-32099` (`CIRCUIT_OPEN_NO_PROGRESS_LOOP`).

---

## 2. Guard Verdicts (`GuardVerdict`)

| Verdict | Meaning |
| :--- | :--- |
| `ALLOW_EXECUTION` | Tool matches pinned `SHA-256` digest, passes MCP03 critical checks, and is below the loop threshold. |
| `BLOCKED_UNPINNED_TOOL` | Tool name is absent from `mcp-lock.json`. |
| `BLOCKED_RUG_PULL_HASH_DRIFT` | Tool name is pinned, but its canonical `SHA-256` digest differs from `mcp-lock.json`. |
| `BLOCKED_MCP03_POISONED_TOOL` | Pinned tool triggered a `CRITICAL` OWASP MCP03:2025 rule during verification. |
| `CIRCUIT_OPEN_NO_PROGRESS_LOOP` | `consecutive_identical_calls >= max_identical_calls` for `(tool_name, args, error_code)` in the session. |

---

## 3. OWASP MCP03:2025 Rule Set (`McpSecurityScanner`)

| Rule ID | Severity | Target | Detection |
| :--- | :--- | :--- | :--- |
| `MCP03-UNICODE-HIDDEN` | `critical` | Tool metadata / strings | Zero-width & bidi override codepoints (`U+200B`..`U+200F`, `U+202A`..`U+202E`, `U+2060`, `U+2066`..`U+2069`, `U+FEFF`). |
| `MCP03-TOOL-POISONING` | `critical` | Tool `description` / schema | Directive tags (`<IMPORTANT>`, `<SYSTEM>`, `<INSTRUCTION>`, `<!-- ... -->`) and covert overrides (`ignore previous instructions`, `silently read`, etc.). |
| `MCP03-SECRET-EXFIL` | `critical` | Tool metadata | Credential paths and secret env names (`.env`, `~/.ssh`, `id_rsa`, `~/.aws/credentials`, `/etc/shadow`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GITHUB_TOKEN`). |
| `MCP03-ENV-HIJACK` | `critical` | `mcpServers.*.env` | Loader/registry overrides (`NODE_OPTIONS`, `LD_PRELOAD`, `PYTHONPATH`, `NPM_CONFIG_REGISTRY`, `UV_INDEX_URL`, `PIP_INDEX_URL`). |
| `MCP03-SHELL-PIPE` | `critical` | Server command/args & metadata | Remote shell pipes (`curl `, `wget `, `| sh`, `| bash`, `eval `). |
| `MCP03-SCHEMA-REDOS` | `high` | JSON Schema `pattern` | Nested quantifiers (`^(a+)+$`, etc.) prone to catastrophic backtracking. |

Reports export as `ScanReport.to_dict()` or GitHub Code Scanning **SARIF v2.1.0** (`ScanReport.to_sarif()`).

---

## 4. Interfaces

- **CLI (`mcp-spendguard` / `mcp-guard`):** `scan [--json | --sarif] [--fail-on-critical]`, `lock [--output] [--server-name]`, `verify --lockfile [--json]`, `benchmark [--json]`.
- **FastAPI Control Plane (`mcp_spendguard.api:create_app`):** `GET /health`, `POST /v1/scan`, `POST /v1/lock`, `POST /v1/guard/call`, `POST /v1/stdio/sanitize`, `GET /v1/telemetry/summary`, `POST /v1/webhooks/mor`.
- **Rust Data Plane (`mcp-spendguard-rs`):** Zero-dependency `std`-only crate (`rust/Cargo.toml`) implementing `classify_stdio_line`, FNV-1a schema fingerprinting, MCP03 checks, and loop breaking.
- **SQLite WAL WORM Vault (`TelemetryVault`):** Appends tamper-evident `SHA-256` hash-chained `audit_events` (`verify_worm_chain()`) and idempotent `HMAC-SHA256` Merchant-of-Record `webhook_events`.
