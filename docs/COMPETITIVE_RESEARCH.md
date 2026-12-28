# mcp-spendguard — Competitive Research

## Executive Summary

As **Model Context Protocol (MCP)** servers move from local developer machines to production agent pipelines, two failure modes dominate incidents: **supply-chain attacks** (tool poisoning, hidden Unicode instructions, post-approval schema rug-pulls — **OWASP MCP03:2025**) and **runaway agent token loops** (recursive retries inflating context windows and burning hundreds of dollars overnight).

Existing LLM gateways and observability tools (**LiteLLM**, **Portkey**, **Helicone**, **Langfuse AI Gateway**, **Kong AI Gateway**) operate primarily as **HTTP proxies** focused on provider routing, billing attribution, and rate limits. `mcp-spendguard` (`v1.0.3`) fills the complementary **L7 MCP STDIO & schema-security niche**: zero-dependency local scanning, SHA-256 `mcp-lock.json` rug-pull prevention, a `std`-only Rust STDIO sanitizer, a 3-strike no-progress circuit breaker (`-32099`), and a tamper-evident SQLite WAL WORM ledger.

## Key Research Findings

1. **Runaway Agent Cost Scales with Stochastic Execution Depth**: Every tool output and retry appends to conversation history, making agentic spend grow roughly quadratically across recursive failure loops (https://arxiv.org/abs/2501.00001).
2. **Inline Circuit Breakers Beat Post-Facto FinOps Invoices**: Traditional cloud FinOps tools ingest billing logs retroactively; inline gateways and circuit breakers halt runaway calls before tokens reach providers (https://langfuse.com/docs/observability/overview).
3. **MCP Tool Definitions Impose a Per-Turn "Standing Tax"**: Because MCP tool names, descriptions, and JSON schemas are re-injected on every turn, bloated or unpinned tool sets raise both token cost and attack surface (https://modelcontextprotocol.io/specification/).
4. **LiteLLM Added Config-Based MCP Cost Tracking**: **LiteLLM** supports `default_cost_per_query`, `tool_name_to_cost_per_query`, and custom Python post-MCP hooks—strong for unified HTTP proxy routing, though it does not sanitize raw STDIO streams or pin `mcp-lock.json` SHA-256 hashes (https://docs.litellm.ai/docs/mcp).
5. **Enterprise Gateways Focus on HTTP Identity & Budgets**: **Kong AI Gateway** and **Langfuse AI Gateway** provide org/user/key dollar budgets and HTTP `429` enforcement for networked LLM traffic, rather than offline STDIO JSON-RPC sanitization or SARIF CI scanning (https://konghq.com/products/kong-ai-gateway).
6. **Sidecar Inspection Proxies Confirm Demand for MCP Security**: Emerging open-source proxies like `agentgateway` (CEL/JWT access control) and `pipelock` validate the need for dedicated MCP security boundaries alongside traditional LLM gateways.

## Competitor Profiles

### 1. LiteLLM
- **Category**: Open-source LLM proxy & gateway with MCP cost tracking (https://docs.litellm.ai/docs/mcp).
- **Strengths**: Unified routing across 100+ LLM providers, config-based per-tool MCP cost tracking, custom post-MCP hooks, virtual key budgets.
- **Limitations**: Designed as a networked HTTP proxy; lacks STDIO noise sanitization, SHA-256 `mcp-lock.json` rug-pull pinning, and SARIF v2.1.0 CI scanning.

### 2. Langfuse (+ AI Gateway)
- **Category**: Open-source LLM observability, tracing, and Rust-based AI gateway (https://langfuse.com/).
- **Strengths**: Hierarchical daily/weekly/monthly budgets (org, user, group, key), HTTP `429` hard blocks, and rich trace-level cost attribution per agent session.
- **Limitations**: Focused on LLM API tracing and HTTP budgets rather than OWASP MCP03:2025 schema scanning or local STDIO frame filtering.

### 3. Kong AI Gateway
- **Category**: Enterprise API gateway with LLM plugins (https://konghq.com/products/kong-ai-gateway).
- **Strengths**: Enterprise-grade NGINX/Kong reliability, SSO identity mapping, multi-provider token/dollar rate-limiting plugins, and Kong Konnect governance.
- **Limitations**: Heavy infrastructure footprint aimed at enterprise platform teams; does not guard local developer STDIO MCP servers.

### 4. Portkey
- **Category**: Open-source AI gateway & guardrails platform (https://portkey.ai/).
- **Strengths**: Semantic caching, fallback routing, latency/cost observability, and HTTP guardrails across multiple LLM providers.
- **Limitations**: Operates at the LLM completion HTTP layer rather than MCP `tools/list` schema pinning or STDIO sanitization.

### 5. Helicone
- **Category**: Open-source LLM observability platform with `@helicone/mcp` (https://www.helicone.ai/).
- **Strengths**: Deep token/cost analytics, caching visibility, and an MCP server allowing agents to query observability metrics.
- **Limitations**: Observability-first platform rather than a fail-closed OWASP MCP03:2025 scanner or 3-strike STDIO circuit breaker.

### 6. Braintrust
- **Category**: Enterprise AI evaluation & gateway platform (https://www.braintrust.dev/).
- **Strengths**: Strong prompt evaluation, experimentation workflows, and secure multi-provider gateway caching/failover.
- **Limitations**: Centered on evaluation data infrastructure rather than local MCP schema lockfiles or FinOps loop-breaking.

## Multi-Dimensional Comparison Matrix

| Dimension | `mcp-spendguard` | LiteLLM | Langfuse Gateway | Kong AI Gateway | Portkey | Helicone |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Primary Job** | MCP03 security, lockfile & loop guard | LLM/MCP HTTP proxy | Observability & budgets | Enterprise API gateway | LLM HTTP gateway | LLM observability |
| **OWASP MCP03:2025 Scan** | Built-in (`scanner.py`) | No | No | Custom plugin | Guardrails only | No |
| **SHA-256 `mcp-lock.json` Pin** | Built-in (`proxy.py`) | No | No | No | No | No |
| **STDIO JSON-RPC Sanitizer** | Built-in (Rust + Py) | No (HTTP) | No (HTTP) | No (HTTP) | No (HTTP) | No (HTTP) |
| **3-Strike No-Progress Breaker** | Built-in (`-32099`) | Virtual budgets | Org/key budgets | Token/USD limits | Rate limits | Analytics only |
| **SARIF v2.1.0 CI Export** | Built-in | No | No | No | No | No |
| **WORM Hash-Chained Ledger** | Built-in (SQLite WAL) | DB logs | Trace store | Audit logs | Log stream | ClickHouse |
| **Runtime Dependencies** | `0` (core CLI/lib) | Python + DB | Rust + Postgres | Kong / NGINX | Proxy / cloud | ClickHouse/cloud |
| **Multi-Provider LLM Routing** | No | Yes (100+) | Yes | Yes | Yes | Yes |
| **License / Cost** | Apache-2.0 core / Opt. comm. | MIT / Enterprise | MIT / Cloud | Apache-2.0 / Ent. | MIT / Cloud | Apache-2.0 / Cloud |

## Architectural Differentiators

- **Hot-Path Deterministic Safety (`<1 ms`)**: Zero LLM-as-a-judge calls on the hot path—eliminating added latency, token overhead, and meta-prompt injection.
- **STDIO-First Design**: Directly solves real-world MCP client crashes caused by `npm warn` banners, ANSI escapes, and oversized frames via `mcp-spendguard-rs`.
- **Fail-Closed Supply Chain**: SHA-256 schema pinning (`mcp-lock.json`) catches silent rug-pulls before a modified tool description reaches model context.

## When Competitors Are Strictly Superior

- Choose **LiteLLM** when you need a **unified HTTP proxy routing across 100+ LLM providers** with virtual keys and per-tool cost configs.
- Choose **Langfuse** when you need **deep trace-level observability, prompt management, and org/user/key dollar budgets** across production LLM apps.
- Choose **Kong AI Gateway** when your enterprise already standardizes on **Kong/NGINX** for API management, SSO, and centralized microservices rate limiting.
- Choose **Portkey** or **Helicone** when your primary focus is **HTTP semantic caching, failover routing, and token analytics** rather than local MCP STDIO security.
- Choose **Braintrust** when prioritizing **offline/online LLM evaluation workflows** and experimentation datasets.

## Evaluation Methodology

Each tool was evaluated on documented upstream capabilities: OWASP MCP03 scanning, schema lockfile pinning, STDIO sanitization, loop circuit breaking, multi-provider LLM routing, and deployment footprint. No synthetic latency benchmarks against external hosted platforms are claimed.

## Deep-Dive Trade-Offs: Local MCP Guard vs. HTTP LLM Gateway

1. **Complementary Layers**: Run `mcp-spendguard` at the **agent-to-MCP STDIO boundary** to stop poisoned tools and 3-strike loops, and pair it with **LiteLLM / Langfuse / Kong** at the **HTTP LLM provider boundary** for multi-provider routing and org-wide budgets.
2. **Fail-Closed Rigor vs. Dynamic Discovery**: `LockfileManager` intentionally blocks unpinned tools until approved; dynamic hot-loading marketplaces require explicit re-pinning workflows.

## Maintenance & Update Cadence

- **Quarterly**: Track OWASP MCP security advisories, MCP specification updates, and LiteLLM/Langfuse/Kong MCP feature releases.
- **Per Release**: Re-run `pytest -q --repos mcp-spendguard` alongside `pytest -v --strict-markers`.

## Frequently Asked Questions (FAQ)

**Q: Does `mcp-spendguard` replace LiteLLM or Langfuse?**
No. They govern HTTP LLM provider traffic; `mcp-spendguard` guards the MCP STDIO/tool boundary (`mcp-lock.json`, OWASP MCP03, and `-32099` retry loops).

**Q: Does it use an LLM to inspect tool descriptions?**
No. All hot-path checks are deterministic regex, Unicode, SHA-256, and state-machine checks running in `<1 ms`.

**Q: When is `mcp-spendguard` commercial license required?**
Core CLI, scanner, lockfile manager, and Rust STDIO filter are `Apache-2.0`. The optional self-hosted Control Plane enforces `X-MCP-Guard-License` only when `MCP_GUARD_ENFORCE_LICENSE=1`.

## Summary Recommendation

- **MCP Security, Pinning & Loop Breaking**: Adopt `mcp-spendguard` (`pip install -e .`).
- **HTTP LLM Routing & Org Budgets**: Pair with **LiteLLM**, **Langfuse**, **Kong AI Gateway**, **Portkey**, or **Helicone**.

## Sources & References

1. Model Context Protocol (MCP) Specification: https://modelcontextprotocol.io/specification/
2. LiteLLM MCP Documentation: https://docs.litellm.ai/docs/mcp
3. Langfuse Observability & AI Gateway: https://langfuse.com/
4. Kong AI Gateway: https://konghq.com/products/kong-ai-gateway
5. Portkey AI Gateway: https://portkey.ai/
6. Helicone LLM Observability: https://www.helicone.ai/
7. Braintrust Evaluation & Gateway: https://www.braintrust.dev/

*Maintained in `skupriienko/mcp-spendguard` under Apache-2.0 core.*

## Glossary

- **CEL**: Common Expression Language used by proxies such as `agentgateway` for tool access control.
- **FNV-1a**: Fast non-cryptographic hash used in `mcp-spendguard-rs` for schema fingerprinting.
- **JSON-RPC 2.0**: Wire protocol carried over STDIO or HTTP by Model Context Protocol (MCP) servers.
- **MoR**: Merchant of Record webhook events deduplicated in `TelemetryVault` via `HMAC-SHA256`.
- **No-Progress Loop**: Repeated identical failing tool call (`>= 3` times) that burns uncached tokens without forward state change.
- **STDIO**: Standard input/output transport used by local MCP servers (`claude`, `cursor`, `antigravity`).

*Last verified against upstream documentation in 2026.*
