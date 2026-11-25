---
name: mcp-trust-spend-guard
description: Deterministic L7 MCP Proxy, SHA-256 Schema Lockfile (mcp-lock.json), OWASP MCP03 Anti-Poisoning Scanner & No-Progress Token-Loop Circuit Breaker.
---

# Skill: Enterprise MCP Trust & Runaway Spend Guard

Use `mcp-trust-guard` whenever auditing, pinning, or proxying Model Context Protocol (`MCP`) servers (`mcpServers`, `server.json`, `tools/list`, or `tools/call`) to prevent **OWASP MCP03:2025 Tool Poisoning**, dynamic schema rug-pulls, `stdout` JSON-RPC stream corruption, and multi-million-token runaway retry loops.

## Commands

```bash
# 1. Scan an MCP configuration or tools/list payload for OWASP MCP03 vectors
mcp-trust-guard scan examples/poisoned_mcp_server.json --fail-on-critical

# 2. Export GitHub Code Scanning SARIF v2.1.0 report
mcp-trust-guard scan examples/poisoned_mcp_server.json --sarif

# 3. Generate a cryptographic SHA-256 schema lockfile (mcp-lock.json)
mcp-trust-guard lock examples/safe_mcp_server.json --output mcp-lock.json

# 4. Verify live MCP tools against a pinned lockfile
mcp-trust-guard verify examples/safe_mcp_server.json --lockfile mcp-lock.json --json

# 5. Run the <5ms L7 proxy latency benchmark
mcp-trust-guard benchmark --json
```
