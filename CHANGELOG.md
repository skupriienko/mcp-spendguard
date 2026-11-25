# Changelog — Enterprise MCP Trust & Runaway Spend Guard (`mcp-trust-spend-guard`)

All notable changes to this project will be documented in this file.

## [1.0.0] - 2026-11-24 (`2026.11.24`)

### Added
- **Module A (`scanner.py`):** Deterministic static and runtime scanner for **OWASP MCP03:2025 Tool Poisoning / Schema Rug-Pull** (`MCP03-UNICODE-HIDDEN`, `MCP03-TOOL-POISONING`, `MCP03-SECRET-EXFIL`, `MCP03-ENV-HIJACK`, `MCP03-SHELL-PIPE`, `MCP03-SCHEMA-REDOS`) with GitHub Code Scanning **SARIF v2.1.0** export.
- **Module B (`proxy.py` & `rust/`):**
  - Cryptographic `SHA-256` Schema Hash-Pinning (`mcp-lock.json`) detecting post-approval tool description mutations (`BLOCKED_RUG_PULL_HASH_DRIFT`) and dynamic shadow tools (`BLOCKED_UNPINNED_TOOL`).
  - **No-Progress Token-Loop Circuit Breaker** halting identical failing tool retry loops (`CIRCUIT_OPEN_NO_PROGRESS_LOOP`, JSON-RPC `-32099`) before multi-million token burn.
  - **STDIO Stream Sanitizer** separating valid JSON-RPC 2.0 frames on `stdout` from non-JSON diagnostic noise (`gemini-cli#3928` mitigation).
  - Standalone zero-dependency **Rust L7 Data Plane** (`rust/Cargo.toml`, `mcp-trust-guard-rs`) with FNV-1a schema fingerprinting and sub-microsecond evaluation.
- **Module C (`storage.py`, `api.py`, `cli.py`):**
  - SQLite WAL `TelemetryVault` with cryptographic **SHA-256 WORM hash-chaining** and idempotent Merchant-of-Record (`$199/mo`) webhook ingestion (`HMAC-SHA256`).
  - **FastAPI Control Plane** (`/health`, `/v1/scan`, `/v1/lock`, `/v1/guard/call`, `/v1/stdio/sanitize`, `/v1/telemetry/summary`, `/v1/webhooks/mor`).
  - **Cross-Platform Packaging:** PEP 517/621 `pyproject.toml`, PEP 561 `py.typed`, `conda-forge` recipe (`conda-recipe/meta.yaml`), multi-stage `Dockerfile`, and GitHub Actions CI.
