# Commercial License & Community Grant (`LICENSE-COMMERCIAL.md`)

**Copyright (c) 2026 Serhii Kupriienko (`mcp-trust-spend-guard`). All rights reserved.**

This repository operates under an **Open-Core Dual-Contour Model** combining open-source core tooling (`Apache-2.0`) with a commercial Enterprise Control Plane & Audit License (`$199/mo`).

---

## 1. Permanently Open-Source Core (`Apache-2.0`)

The following core components remain permanently free and open-source under the **Apache License, Version 2.0** ([`LICENSE`](LICENSE)), including for distribution via **PyPI**, **conda-forge**, and open-source CI pipelines:

- Local CLI commands (`mcp-trust-guard scan`, `lock`, `verify`, `benchmark`)
- Static/runtime `McpSecurityScanner` (`OWASP MCP03:2025` rules)
- Cryptographic `LockfileManager` (`mcp-lock.json` SHA-256 pinning) and `StdioSanitizer`
- Zero-dependency Rust L7 STDIO filter (`rust/src/lib.rs`, `rust/src/main.rs`)

---

## 2. Small-Team & Community Seed Grant (`< 200` Employees — Free)

Subject to compliance with these terms, Licensor grants a **no-cost Community Seed License** for self-hosted internal use of the FastAPI Control Plane (`api.py`) and local `TelemetryVault` (`storage.py`) (`MCP_GUARD_ENFORCE_LICENSE=0`) exclusively to:

1. Individual developers, open-source maintainers, and non-profit academic researchers; OR
2. Commercial organizations that, together with all corporate affiliates, employ **strictly fewer than 200 employees** (`< 200` total headcount) AND generate **less than $10M USD** in annual gross revenue, provided the deployment is for internal engineering use only and is **not** resold as a hosted SaaS, MSP, or managed AI gateway.

---

## 3. Commercial Enterprise Subscription (`>= 200` Employees or Regulated Audit Production — `$199/mo`)

A paid commercial subscription (**`$199/month` per workspace/gateway**, provisioned via Merchant-of-Record [`/v1/webhooks/mor`](src/mcp_trust_spend_guard/api.py) with an active `mcp_guard_live_...` token supplied in header `X-MCP-Guard-License` when `MCP_GUARD_ENFORCE_LICENSE=1`) is **mandatory** for any organization or deployment where ANY of the following applies:

1. **200+ Employee Threshold:** The Organization (including parent, subsidiary, or affiliated entities) has **200 or more employees** (`>= 200`) or **`>= $10M USD`** annual revenue.
2. **Enterprise Control Plane & Compliance Governance:** Production use of team-wide live `/v1/guard/call` proxy enforcement, cryptographic `WORM` hash-chained `TelemetryVault` reports (`/v1/telemetry/summary`) for `SOC 2` / `ISO 27001` / `PCI DSS` evidence, or GitHub Code Scanning **SARIF v2.1.0** PR gating (`/v1/scan` with `include_sarif=true`).
3. **Commercial Multi-Tenant / Managed Hosting:** Offering `mcp-trust-spend-guard` Control Plane capabilities to third parties as a hosted or embedded service.

---

## 4. Enforcement & Purchase

- Unlicensed commercial calls to Pro/Enterprise endpoints under `MCP_GUARD_ENFORCE_LICENSE=1` return `HTTP 402 Payment Required` with a direct checkout URL.
- Subscriptions are processed automatically through our **Merchant-of-Record (currently Paddle; `$199/mo`, global VAT/Sales Tax handled automatically)**, which triggers a signed `HMAC-SHA256` webhook (`/v1/webhooks/mor`) to issue an instant `mcp_guard_live_...` license key with zero manual onboarding.
- Supported verification modes include online key validation (`/v1/license/verify`) and offline cryptographically signed tokens (`Ed25519` / `JWT`) for air-gapped or VPC-isolated deployments.
- *Note: Specific Merchant-of-Record or payment fulfillment providers may be updated over time as billing infrastructure evolves.*
