# Enterprise MCP Trust & Runaway Spend Guard (`mcp-trust-spend-guard`)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](pyproject.toml)
[![Rust: 2021 Edition](https://img.shields.io/badge/Rust-2021%20Edition-orange.svg)](rust/Cargo.toml)
[![Conda-Forge Ready](https://img.shields.io/badge/conda--forge-noarch%3A%20python-green.svg)](conda-recipe/meta.yaml)
[![Security: OWASP MCP03:2025](https://img.shields.io/badge/OWASP-MCP03%3A2025%20Guard-brightgreen.svg)](#%EF%B8%8F-security--finops-threats-neutralized)

**Deterministic L7 Model Context Protocol (`MCP`) Proxy, Cryptographic `SHA-256` Schema Lockfile (`mcp-lock.json`), OWASP MCP03:2025 Anti-Poisoning Scanner, `stdout` Stream Sanitizer & No-Progress Token-Loop Circuit Breaker.**

> **Portfolio Lineage:** Flagship **100% Founder Stack Match (`🟢 DIRECT 🌟`)** implementation of **Prototype #12 (`mcp-trust-spend-guard`, Overall MCDA Rank #2 — `96.0 / 100`, Ideality $I = 8.00$, 100% `Code Nodes`)** from `domain:business`.

---

## 🛡️ Security & FinOps Threats Neutralized

1. **OWASP MCP03:2025 Tool Poisoning & Schema Rug-Pulls (`CVE-2025-54136`):**
   - Cryptographic `SHA-256` canonical schema hash-pinning (`mcp-lock.json`) immediately blocks post-approval tool description tampering (`BLOCKED_RUG_PULL_HASH_DRIFT`) and unauthorized dynamic tool injection (`BLOCKED_UNPINNED_TOOL`).
   - Static & runtime screening catches hidden **Unicode Bidi / Zero-Width Trojan Source** (`MCP03-UNICODE-HIDDEN`), covert cross-tool prompt directives (`MCP03-TOOL-POISONING`), credential file exfiltration (`~/.ssh/id_rsa`, `.env`, `~/.aws/credentials` — `MCP03-SECRET-EXFIL`), loader/registry env hijacking (`NODE_OPTIONS`, `LD_PRELOAD`, `PYTHONPATH`, `npm_config_registry` — `MCP03-ENV-HIJACK`), and catastrophic JSON Schema regex backtracking (`MCP03-SCHEMA-REDOS`).
2. **Runaway 40M-Token Agent Retry Loops (`antigravity-cli#1646`, `claude-code#15909`):**
   - **No-Progress Token-Loop Circuit Breaker** tracks normalized `(tool_name, canonical_args_sha256, error_code)` signatures per session in $O(1)$ memory and opens the circuit on the 3rd identical non-progressing retry (`CIRCUIT_OPEN_NO_PROGRESS_LOOP`, JSON-RPC code `-32099`), recording exact tokens and USD saved in a **SQLite WAL WORM hash-chained vault**.
3. **STDIO `stdout` Log Corruption (`gemini-cli#3928`):**
   - **STDIO Stream Sanitizer** (implemented in both Python and a zero-dependency **Rust** data-plane binary `mcp-trust-guard-rs`) diverts npm warnings, ANSI logs, and oversized payloads on `stdout` to `stderr`, passing only valid JSON-RPC 2.0 frames.

---

## 🏗️ Dual-Engine Architecture (100% Founder Stack Match)

```text
mcp-trust-spend-guard/
├── src/mcp_trust_spend_guard/
│   ├── __init__.py          # Public API exports
│   ├── py.typed             # PEP 561 strict typing marker
│   ├── models.py            # Frozen slot dataclasses & SARIF v2.1.0 serializer
│   ├── scanner.py           # OWASP MCP03 static/runtime scanner & ReDoS detector
│   ├── proxy.py             # SHA-256 LockfileManager, StdioSanitizer & CircuitBreaker
│   ├── storage.py           # SQLite WAL WORM hash-chained vault & MoR webhook ledger
│   ├── api.py               # FastAPI Control Plane (/v1/scan, /v1/lock, /v1/guard/call, ...)
│   └── cli.py               # Zero-dependency CLI (mcp-trust-guard / mcp-guard)
├── rust/                    # Zero-dependency Rust 2021 L7 Data Plane (mcp-trust-guard-rs)
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs           # Sub-microsecond FNV-1a pinning, MCP03 & Loop Breaker
│       └── main.rs          # Streaming STDIO JSON-RPC 2.0 sanitizer binary
├── conda-recipe/meta.yaml   # Reproducible conda-forge noarch: python recipe
├── examples/                # Safe and poisoned MCP server test payloads
├── tests/                   # Classic TDD pytest -W error specification suite
├── Dockerfile               # Multi-stage Rust + Python 3.12 production container
└── pyproject.toml           # PEP 517/621 packaging, Ruff & Mypy --strict config
```

---

## ⚡ Quickstart & Installation

### 1. Editable Install (Zero Mandatory Dependencies)
```bash
pip install -e .
# Or with FastAPI Control Plane & development toolchain:
pip install -e ".[dev]"
```

### 2. CLI Usage (`mcp-trust-guard`)
```bash
# Scan an MCP configuration or tools/list JSON for OWASP MCP03 vectors
mcp-trust-guard scan examples/poisoned_mcp_server.json

# Export GitHub Code Scanning SARIF v2.1.0 report
mcp-trust-guard scan examples/poisoned_mcp_server.json --sarif

# Generate a cryptographic SHA-256 lockfile (mcp-lock.json)
mcp-trust-guard lock examples/safe_mcp_server.json --output mcp-lock.json

# Verify live MCP tools against the pinned lockfile
mcp-trust-guard verify examples/safe_mcp_server.json --lockfile mcp-lock.json --json

# Run the <5ms L7 proxy latency benchmark
mcp-trust-guard benchmark --json
```

### 3. Rust L7 Data Plane (`rust/`)
```bash
cd rust
cargo test --offline
cargo build --release --offline
```

---

## 📄 License

Distributed under the [MIT License](LICENSE).
