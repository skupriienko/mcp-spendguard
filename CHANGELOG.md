# Changelog — Enterprise MCP Trust & Runaway Spend Guard (`mcp-spendguard`)

All notable changes to this project will be documented in this file.

## [1.0.3] - 2026-12-22

- Package post-v1.0.2 CI matrix, atheris fuzzing, Rust release build, and pre-commit v4 hygiene standardization; synchronize Python/Rust manifests and verify sterile RC.

## [1.0.2] - 2026-12-12

### Changed
- Standardized CI matrix, packaging floors, 5-tier smoke tests, and release hygiene.

## [1.0.1] - 2026-12-08

### Changed
- Renamed repository, Python package, CLI entrypoints, and Rust crate to `mcp-spendguard` (`mcp_spendguard` / `mcp-spendguard-rs`).
- Updated `pyproject.toml` description and polished `README.md` with version badge, verified examples, technical reference, `When NOT to Use`, and maintainer section.

### Added
- `examples/quickstart.py` end-to-end verification script.
- `docs/spec.md` technical specification.

## [1.0.0] - 2026-11-25

### Added
- **Module A (`scanner.py`):** Deterministic static and runtime scanner for **OWASP MCP03:2025 Tool Poisoning / Schema Rug-Pull** (`MCP03-UNICODE-HIDDEN`, `MCP03-TOOL-POISONING`, `MCP03-SECRET-EXFIL`, `MCP03-ENV-HIJACK`, `MCP03-SHELL-PIPE`, `MCP03-SCHEMA-REDOS`) with GitHub Code Scanning **SARIF v2.1.0** export.
- **Module B (`proxy.py` & `rust/`):**
  - Cryptographic `SHA-256` Schema Hash-Pinning (`mcp-lock.json`) detecting post-approval tool description mutations (`BLOCKED_RUG_PULL_HASH_DRIFT`) and dynamic shadow tools (`BLOCKED_UNPINNED_TOOL`).
  - **No-Progress Token-Loop Circuit Breaker** halting identical failing tool retry loops (`CIRCUIT_OPEN_NO_PROGRESS_LOOP`, JSON-RPC `-32099`) before multi-million token burn.
  - **STDIO Stream Sanitizer** separating valid JSON-RPC 2.0 frames on `stdout` from non-JSON diagnostic noise (`gemini-cli#3928` mitigation).
  - Standalone zero-dependency **Rust L7 Data Plane** (`rust/Cargo.toml`, `mcp-spendguard-rs`) with FNV-1a schema fingerprinting and sub-microsecond evaluation.
- **Module C (`storage.py`, `api.py`, `cli.py`):**
  - SQLite WAL `TelemetryVault` with cryptographic **SHA-256 WORM hash-chaining** and idempotent Merchant-of-Record (`$199/mo`) webhook ingestion (`HMAC-SHA256`).
  - **FastAPI Control Plane** (`/health`, `/v1/scan`, `/v1/lock`, `/v1/guard/call`, `/v1/stdio/sanitize`, `/v1/telemetry/summary`, `/v1/webhooks/mor`).
  - **Open-Core Dual-Contour Licensing:** `Apache-2.0` Core (`LICENSE`) plus `LICENSE-COMMERCIAL.md` Community Seed Grant (`< 200` employees & `< $10M` revenue free via `MCP_GUARD_ENFORCE_LICENSE=0`) and Commercial Enterprise Control Plane (`>= 200` employees or regulated audit `$199/mo` via `MCP_GUARD_ENFORCE_LICENSE=1` enforcing `X-MCP-Guard-License` -> `HTTP 402` using `TelemetryVault.verify_license_token()`).
  - **Architecture & Operations Manual:** Comprehensive 4-layer defense specification and 4-mode launch guide in `docs/ARCHITECTURE_AND_USAGE.md`.
  - **Cross-Platform Packaging & Hygiene Guards:** PEP 517/621 `pyproject.toml`, PEP 561 `py.typed`, `conda-forge` recipe (`conda-recipe/meta.yaml`), multi-stage `Dockerfile`, GitHub Actions CI, 11-test `pytest -W error` suite, and 3-test offline Rust suite.
