# Architecture & Operations Manual (`mcp-trust-spend-guard`)

> **Overview:** Core summary in [README.md](../README.md) · Agent skill contract in [SKILL.md](../SKILL.md) · Licensing terms in [LICENSE](../LICENSE) and [LICENSE-COMMERCIAL.md](../LICENSE-COMMERCIAL.md).

**Enterprise MCP Trust & Runaway Spend Guard** operates as a **100% deterministic L7 security firewall and FinOps circuit breaker** sitting between any AI agent runner (Claude Code, Cursor, Antigravity, custom orchestrators) and **Model Context Protocol (`MCP`)** servers.  
No LLM is ever invoked on the runtime verification path—all enforcement relies on cryptographic hashing, deterministic state machines, and ReDoS-safe pattern matching, delivering **`~0.11 ms` average per-call latency** (45x faster than the `< 5.0 ms` SLA).

---

## ⚙️ 1. Four-Layer Deterministic Defense Pipeline

```text
[AI Agent] ──(JSON-RPC 2.0)──▶ [MCP Trust & Spend Guard] ──▶ [MCP Server (npx / uvx / HTTP)]
                                  │  1. STDIO Sanitizer (stdout -> stderr, <= 1 MiB)
                                  │  2. OWASP MCP03:2025 Static/Runtime Scanner
                                  │  3. SHA-256 Schema Lockfile (mcp-lock.json)
                                  │  4. No-Progress Loop Circuit Breaker (3x strike)
                                  ▼
                         [SQLite WAL WORM Vault] (SHA-256 hash chain + tokens/$ saved)
```

### Layer 1: STDIO Stream Sanitizer (`StdioSanitizer` / `mcp-trust-guard-rs`)
- **Implementation:** [`StdioSanitizer`](../src/mcp_trust_spend_guard/proxy.py) (`Python`) and [`classify_stdio_line`](../rust/src/lib.rs) / [`rust/src/main.rs`](../rust/src/main.rs) (`Rust`).
- **Behavior:** Real-world MCP servers frequently emit `npm warn` banners, ANSI color logs, or oversized blobs to `stdout` (`gemini-cli#3928`), breaking downstream JSON-RPC parsers. The sanitizer admits only valid JSON-RPC 2.0 frames up to `MAX_FRAME_BYTES = 1_048_576` bytes (`1 MiB`) on `stdout` and diverts all non-JSON or oversized lines to `stderr` prefixed with `[MCP-STDIO-SANITIZER]` / `[STDIO_GUARD_OVERSIZED_FRAME]`.

### Layer 2: OWASP MCP03:2025 Anti-Poisoning Scanner (`McpSecurityScanner`)
- **Implementation:** [`McpSecurityScanner`](../src/mcp_trust_spend_guard/scanner.py) with SARIF v2.1.0 export in [`ScanReport.to_sarif()`](../src/mcp_trust_spend_guard/models.py).
- **Inspects `mcpServers` configs and `tools/list` schemas across 6 attack classes:**
  1. `MCP03-UNICODE-HIDDEN` (`CRITICAL`) — invisible zero-width and bidirectional override codepoints (`U+200B`..`U+200F`, `U+202A`..`U+202E`, `U+2060`, `U+2066`..`U+2069`, `U+FEFF`).
  2. `MCP03-TOOL-POISONING` (`CRITICAL`) — concealed directives (`<IMPORTANT>`, `<SYSTEM>`, `ignore previous instructions`, `silently read`, `<!-- ... -->`).
  3. `MCP03-SECRET-EXFIL` (`CRITICAL`) — covert references to `.env`, `~/.ssh`, `id_rsa`, `~/.aws/credentials`, `/etc/shadow`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or `GITHUB_TOKEN`.
  4. `MCP03-ENV-HIJACK` (`CRITICAL`) — loader/registry hijack variables (`NODE_OPTIONS`, `LD_PRELOAD`, `PYTHONPATH`, `NPM_CONFIG_REGISTRY`, `UV_INDEX_URL`, `PIP_INDEX_URL`).
  5. `MCP03-SHELL-PIPE` (`CRITICAL`) — remote shell execution pipes (`curl `, `wget `, `| sh`, `| bash`, `eval `).
  6. `MCP03-SCHEMA-REDOS` (`HIGH`) — nested quantifiers in JSON Schema `pattern` fields (`^(a+)+$`) causing catastrophic backtracking.

### Layer 3: Cryptographic `SHA-256` Schema Lockfile (`LockfileManager` + `mcp-lock.json`)
- **Implementation:** [`canonicalize_tool_schema()` & `LockfileManager`](../src/mcp_trust_spend_guard/proxy.py).
- **Behavior:** Canonicalizes `{name, description, inputSchema, annotations}` with sorted keys and computes a deterministic `SHA-256` digest stored in `mcp-lock.json`:
  - Unknown dynamically injected tools return `BLOCKED_UNPINNED_TOOL`.
  - Post-approval description or parameter mutations return `BLOCKED_RUG_PULL_HASH_DRIFT`.
  - Critical `MCP03` violations inside tool definitions return `BLOCKED_MCP03_POISONED_TOOL`.

### Layer 4: No-Progress Token-Loop Circuit Breaker & WORM Vault (`NoProgressCircuitBreaker` + `TelemetryVault`)
- **Implementation:** [`NoProgressCircuitBreaker`](../src/mcp_trust_spend_guard/proxy.py) and [`TelemetryVault`](../src/mcp_trust_spend_guard/storage.py).
- **Circuit Breaker:** Hashes `(tool_name, canonical_args, error_code)` per `session_id` in bounded $O(1)$ memory. On the **3rd consecutive identical non-progressing call** (`max_identical_calls=3`), it trips with verdict `CIRCUIT_OPEN_NO_PROGRESS_LOOP` and returns standard JSON-RPC error **`-32099`** before millions of uncached tokens are burned.
- **SQLite WAL WORM Vault & MoR Billing:** Records every evaluation in `audit_events` linked by a tamper-evident `SHA-256` chain (`prev_hash -> event_hash`, verified via `verify_worm_chain()`), tracks `estimated_tokens_saved` and `estimated_usd_saved`, and idempotently processes Merchant-of-Record webhooks into `webhook_events`.

---

## 💳 2. Open-Core Licensing (`Apache-2.0` + `LICENSE-COMMERCIAL.md`)

- **Open-Source Core (`Apache-2.0`, [`LICENSE`](../LICENSE)):** CLI (`scan`, `lock`, `verify`, `benchmark`), `McpSecurityScanner`, `LockfileManager`, `StdioSanitizer`, and Rust STDIO filter remain permanently open-source (`PyPI` and `conda-forge` compatible).
- **Small-Team Community Seed Grant (`< 200` Employees — Free):** By default (`MCP_GUARD_ENFORCE_LICENSE=0`), the Control Plane runs in `community_seed_under_200` mode, free for solo developers, OSS projects, and organizations with **fewer than 200 employees** (`< $10M` annual revenue).
- **Commercial Enterprise Control Plane (`>= 200` Employees or Regulated Audit — `$199/mo`):** Set `MCP_GUARD_ENFORCE_LICENSE=1`. Pro/Enterprise endpoints (`/v1/guard/call`, `/v1/telemetry/summary`, and `/v1/scan` with `include_sarif=true`) require header `X-MCP-Guard-License: mcp_guard_live_...` (`HTTP 402 Payment Required` if missing/invalid), provisioned automatically via signed `HMAC-SHA256` `POST /v1/webhooks/mor`.

---

## 🚀 3. Four Launch Modes

### Mode A — CLI (`mcp-trust-guard` / `mcp-guard`)
Zero mandatory runtime dependencies (pure Python `>= 3.10` stdlib):

```bash
# 1. Scan an MCP server configuration or tools/list JSON for OWASP MCP03 vectors
mcp-trust-guard scan examples/poisoned_mcp_server.json

# 2. Export JSON or GitHub Code Scanning SARIF v2.1.0 report
mcp-trust-guard scan examples/poisoned_mcp_server.json --json
mcp-trust-guard scan examples/poisoned_mcp_server.json --sarif

# 3. Enforce strict CI gate (exits with code 2 if CRITICAL findings exist)
mcp-trust-guard scan examples/poisoned_mcp_server.json --fail-on-critical

# 4. Generate a cryptographic SHA-256 lockfile for approved tools
mcp-trust-guard lock examples/safe_mcp_server.json --output mcp-lock.json --server-name prod-erp

# 5. Verify live tools against the pinned lockfile
mcp-trust-guard verify examples/safe_mcp_server.json --lockfile mcp-lock.json --json

# 6. Run the <5ms L7 proxy latency benchmark
mcp-trust-guard benchmark --json
```

---

### Mode B — FastAPI Control Plane (`uvicorn`)
Requires the optional API extras (`pip install -e ".[api]"`). Launch via the `create_app` factory in [`src/mcp_trust_spend_guard/api.py`](../src/mcp_trust_spend_guard/api.py):

```bash
MCP_GUARD_WEBHOOK_SECRET="replace-with-hmac-secret" \
MCP_GUARD_ENFORCE_LICENSE=1 \
  uvicorn mcp_trust_spend_guard.api:create_app --factory --port 8080
```

Interactive OpenAPI documentation is available at `/docs`.

| Method & Path | License Tier | Purpose |
| :--- | :---: | :--- |
| `GET /health` | `Apache-2.0` / Core | Service status, `licensing_mode`, and `worm_chain_valid` check |
| `POST /v1/scan` | Core (`include_sarif=false`) / Pro (`include_sarif=true`) | Static/runtime OWASP MCP03 scan with optional SARIF v2.1.0 output |
| `POST /v1/lock` | `Apache-2.0` / Core | Generate canonical `SHA-256` `mcp-lock.json` from trusted tools |
| `POST /v1/guard/call` | Seed `<200` / Commercial (`>=200`) | Evaluate `tools/call` (SHA-256 pin + MCP03 + Circuit Breaker + WORM log) |
| `POST /v1/stdio/sanitize` | `Apache-2.0` / Core | Separate valid JSON-RPC 2.0 `stdout` frames from log noise |
| `GET /v1/telemetry/summary` | Seed `<200` / Commercial (`>=200`) | Aggregate blocked counts, broken loops, saved tokens & USD |
| `POST /v1/webhooks/mor` | MoR Webhook (`HMAC-SHA256`) | Idempotent Paddle/LemonSqueezy webhook provisioning `mcp_guard_live_...` keys |

---

### Mode C — Native Rust L7 STDIO Data Plane (`mcp-trust-guard-rs`)
Zero external crate dependencies (`std`-only, reproducible offline builds) in [`rust/`](../rust/Cargo.toml):

```bash
cd rust
cargo test --offline
cargo build --release --offline

# Stream-filter noisy MCP stdout (non-JSON-RPC lines divert cleanly to stderr)
printf 'npm warn deprecated inflight@1.0.6\n{"jsonrpc":"2.0","id":1,"result":{}}\n' \
  | ./target/release/mcp-trust-guard-rs
```

For embedding directly into Rust services, use [`RustMcpGuard`](../rust/src/lib.rs) (FNV-1a 64-bit schema pinning, `MCP03` detector, and sub-microsecond `CircuitOpenNoProgressLoop`).

---

### Mode D — Python SDK, Docker & Quality Verification

#### Python Library Integration
```python
from pathlib import Path
from mcp_trust_spend_guard import McpGuardGateway, TelemetryVault

tools = [
    {
        "name": "query_inventory",
        "description": "Look up SKU stock quantity.",
        "inputSchema": {"type": "object", "properties": {"sku": {"type": "string"}}},
    }
]

vault = TelemetryVault(Path("guard_telemetry.db"))
gateway = McpGuardGateway.from_tools(tools, server_name="erp-mcp", vault=vault)

decision = gateway.evaluate_call(
    session_id="agent-session-01",
    tool=tools[0],
    args={"sku": "SKU-000123"},
    error_code=None,
)
print(decision.verdict, decision.to_dict())
print(vault.get_summary().to_dict())
```

#### Multi-Stage Docker Container
```bash
docker build -t mcp-trust-spend-guard:1.0.0 .
docker run --rm mcp-trust-spend-guard:1.0.0 benchmark --json
```

#### Full Verification & Linting Suite
```bash
ruff check src tests
mypy --strict src
pytest -W error
cargo test --offline --manifest-path rust/Cargo.toml
```
