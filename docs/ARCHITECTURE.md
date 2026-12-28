# mcp-spendguard — Architecture

## 1. Architectural Overview

`mcp-spendguard` (`v1.0.3`) is a deterministic, dual-plane security and FinOps firewall sitting between AI agent runners (Claude Code, Cursor, Antigravity, custom orchestrators) and **Model Context Protocol (MCP)** servers. Its core CLI, scanner, lockfile manager, and gateway require **zero mandatory Python runtime dependencies** (`dependencies = []`), paired with a `std`-only **Rust 2021 Edition** L7 STDIO filter (`mcp-spendguard-rs`) and an optional FastAPI Control Plane (`api.py`).

Every `tools/list` and `tools/call` passes four deterministic checks on the hot path—with zero LLM calls (`~0.38 ms` Python, sub-millisecond Rust)—stopping tool poisoning, schema rug-pulls, stdout JSON-RPC corruption, and runaway agent token loops before they hit production.

## 2. Dual-Plane Pipeline Diagram

```text
+-----------------------------------------------------------------------------+
|                    AGENT RUNNER (Claude Code / Cursor / ...)                |
|                                     |                                       |
|                                     v                                       |
|  [StdioSanitizer / rust/mcp-spendguard-rs]                                  |
|  Diverts npm warn, ANSI noise & >1 MiB payloads from stdout -> stderr       |
|  (prevents JSON-RPC 2.0 parser crashes)                                     |
|                                     |                                       |
|                                     v                                       |
|  [scanner.py]  McpSecurityScanner (6 OWASP MCP03:2025 rules)                |
|  - Hidden Unicode Bidi / zero-width characters                              |
|  - <IMPORTANT> prompt injections & credential paths (~/.ssh, .env, keys)    |
|  - Loader/registry env hijacks (NODE_OPTIONS, LD_PRELOAD, npm_config_reg)   |
|  - Shell pipes & ReDoS schema regexes -> SARIF v2.1.0 export                |
|                                     |                                       |
|         +---------------------------+---------------------------+           |
|         v                                                       v           |
|  [proxy.py]  LockfileManager                             [proxy.py]         |
|  SHA-256 mcp-lock.json                                   NoProgressCircuit  |
|  - BLOCKED_RUG_PULL_HASH_DRIFT                           Breaker            |
|  - BLOCKED_UNPINNED_TOOL                                 3rd identical err  |
|                                                          -> -32099          |
|         |                                                       |           |
|         +---------------------------+---------------------------+           |
|                                     v                                       |
|  [storage.py]  TelemetryVault (SQLite WAL WORM SHA-256 hash-chained ledger  |
|                + HMAC-SHA256 MoR webhook deduplication)                     |
|  [api.py] / [cli.py]  Optional FastAPI Control Plane & zero-dep CLI         |
+-----------------------------------------------------------------------------+
```

## 3. Source Module Map (`src/mcp_spendguard/` & `rust/`)

| Module | Primary Responsibility | Key Contracts / Guarantees |
| :--- | :--- | :--- |
| `__init__.py` | Public SDK (`GuardVerdict`, `McpGuardGateway`, `TelemetryVault`) | Typed (`py.typed`), clean public API |
| `models.py` | Verdict enums, findings, lockfile & telemetry models | Strict JSON-serializable schemas |
| `scanner.py` | `McpSecurityScanner` (6 OWASP MCP03:2025 rules) | Exports GitHub Code Scanning SARIF v2.1.0 |
| `proxy.py` | `LockfileManager`, `NoProgressCircuitBreaker`, `StdioSanitizer`, `McpGuardGateway` | Deterministic call-time verdicts |
| `storage.py` | `TelemetryVault` SQLite WAL WORM ledger | SHA-256 hash chain + HMAC-SHA256 webhook dedup |
| `api.py` | Optional FastAPI factory (`create_app()`) | `/health`, `/v1/scan`, `/v1/lock`, `/v1/guard/call`, `/v1/stdio/sanitize`, `/v1/telemetry/summary`, `/v1/webhooks/mor` |
| `cli.py` | Zero-dependency CLI (`mcp-spendguard` / `mcp-guard`) | `scan`, `lock`, `verify`, `benchmark` |
| `rust/` | `std`-only `mcp-spendguard-rs` crate (`lib.rs`, `main.rs`) | FNV-1a fingerprinting, MCP03 checks, STDIO filter |

## 4. Core Security & FinOps Invariants

1. **Zero LLM Calls on the Hot Path**: Deterministic string, hash, and state checks run in `<1 ms` without risking recursive LLM cost or prompt injection against a judge model.
2. **Fail-Closed Schema Pinning**: Any post-approval tool description mutation triggers `BLOCKED_RUG_PULL_HASH_DRIFT`, and unpinned tools trigger `BLOCKED_UNPINNED_TOOL`.
3. **STDIO Protocol Integrity**: Non-JSON noise and oversized frames (`> 1 MiB`) are diverted to `stderr` so agent JSON-RPC 2.0 parsers never crash.
4. **Tamper-Evident FinOps Ledger**: `TelemetryVault` records blocked calls and estimated tokens/USD saved in an append-only SQLite WAL WORM SHA-256 hash chain.
5. **Licensing Boundary**: Core CLI, scanner, lockfile manager, and Rust STDIO filter are `Apache-2.0`; optional enterprise control plane enforces `X-MCP-Guard-License` when `MCP_GUARD_ENFORCE_LICENSE=1`.

## 5. AIAG-VDA FMEA (Failure Mode and Effects Analysis)

| ID | Failure Mode | Potential Effect | S | O | D | RPN | Mitigation & Control |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| F1 | Poisoned tool description / `<IMPORTANT>` | Credential exfiltration (`~/.ssh`, `.env`) | 10 | 3 | 1 | 30 | 6 OWASP MCP03:2025 rules in `scanner.py` + `mcp-spendguard-rs` |
| F2 | Silent post-approval schema rug-pull | Hijacked agent tool execution | 9 | 3 | 1 | 27 | SHA-256 `mcp-lock.json` pinning (`BLOCKED_RUG_PULL_HASH_DRIFT`) |
| F3 | `npm warn` or ANSI noise on `stdout` | JSON-RPC 2.0 parser crashes agent | 7 | 4 | 1 | 28 | `StdioSanitizer` + `mcp-spendguard-rs` divert noise to `stderr` |
| F4 | Stuck identical failing tool-call loop | Overnight uncached token burn (`$600+`) | 8 | 4 | 1 | 32 | `NoProgressCircuitBreaker` trips on 3rd strike (`-32099`) |
| F5 | Replayed MoR billing webhook | Double-counted entitlement/telemetry | 6 | 2 | 1 | 12 | `HMAC-SHA256` signature + dedup in `TelemetryVault` |
| F6 | Legitimate idempotent polling tripped | False-positive loop block | 4 | 3 | 2 | 24 | Configurable `max_identical_calls` or omit `error_code` on progress |

## 6. Operational Deployment Modes

- **CLI / CI Mode**: `mcp-spendguard scan config.json --fail-on-critical` or `--sarif` for GitHub Code Scanning.
- **Lockfile Pinning**: `mcp-spendguard lock` pins approved tool schemas; `mcp-spendguard verify` detects drift before release.
- **Embedded Python Gateway**: `McpGuardGateway.from_tools(...)` wraps live agent orchestrators in-process.
- **Rust STDIO Filter**: Pipe MCP server output through `./rust/target/release/mcp-spendguard-rs`.
- **Control Plane API**: Launch `uvicorn mcp_spendguard.api:create_app --factory --port 8080` with `MCP_GUARD_WEBHOOK_SECRET`.

## 7. Verification & Quality Gates

- **Rust Tests**: `cargo test --offline --manifest-path rust/Cargo.toml`
- **Python Tests**: `pytest -v --strict-markers`
- **Lint & Strict Typing**: `ruff check` (`E`, `F`, `W`, `I`, `UP`, `B`, `SIM`, `S`) and `mypy --strict`
- **Latency Benchmark**: `mcp-spendguard benchmark --json` (`< 5 ms` SLA)
- **Related Docs**: `docs/spec.md`, `docs/ARCHITECTURE_AND_USAGE.md`, `SKILL.md`, `docs/COMPETITIVE_RESEARCH.md`

## 8. Scope Boundaries

`mcp-spendguard` does **not** perform semantic LLM-as-a-judge content moderation on natural-language responses, and workflows requiring dynamic unpinned hot-loading of arbitrary MCP schemas at runtime will intentionally be blocked by `LockfileManager`.

## 9. Glossary

- **OWASP MCP03:2025**: Tool-poisoning and prompt-injection risk category for Model Context Protocol servers.
- **Rug Pull**: Post-approval mutation of an MCP tool's description or schema after a user initially trusted it.
- **SARIF v2.1.0**: Static Analysis Results Interchange Format supported by GitHub Code Scanning.
- **WORM**: Write-Once, Read-Many append-only ledger protected by a SHA-256 hash chain in SQLite WAL.

*Verified for `mcp-spendguard` `v1.0.3` (`Apache-2.0` core + optional commercial control plane).*

## 10. Operational Runbook & Verdict Codes

- **`ALLOW_EXECUTION`**: Tool is pinned in `mcp-lock.json`, passes MCP03 scanning, and is below the loop threshold.
- **`BLOCKED_UNPINNED_TOOL`**: Tool schema is missing from `mcp-lock.json` — approve and pin via `mcp-spendguard lock`.
- **`BLOCKED_RUG_PULL_HASH_DRIFT`**: Tool description or schema changed after pinning — inspect diff before re-pinning.
- **`CIRCUIT_OPEN_NO_PROGRESS_LOOP`**: 3rd identical failing call tripped the breaker (JSON-RPC `-32099`).
- **Benchmark SLA**: Verify local latency via `mcp-spendguard benchmark --json` (`< 5 ms` target).
