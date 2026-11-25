"""FastAPI Control Plane for Enterprise MCP Trust & Runaway Spend Guard."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import tempfile
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

from mcp_trust_spend_guard.proxy import (
    LockfileManager,
    McpGuardGateway,
    NoProgressCircuitBreaker,
    StdioSanitizer,
)
from mcp_trust_spend_guard.scanner import McpSecurityScanner
from mcp_trust_spend_guard.storage import TelemetryVault


class ScanRequest(BaseModel):
    payload: dict[str, Any]
    include_sarif: bool = False


class LockRequest(BaseModel):
    server_name: str = "default-mcp-server"
    tools: list[dict[str, Any]] = Field(default_factory=list)


class GuardCallRequest(BaseModel):
    session_id: str
    lockfile: dict[str, Any]
    tool: dict[str, Any]
    args: dict[str, Any] = Field(default_factory=dict)
    error_code: str | None = None


class StdioSanitizeRequest(BaseModel):
    lines: list[str] = Field(default_factory=list)


def create_app(
    db_path: Path | None = None,
    webhook_secret: str | None = None,
    require_license_for_pro: bool | None = None,
) -> FastAPI:
    """Create the FastAPI Control Plane application instance."""
    resolved_db = db_path or (Path(tempfile.gettempdir()) / "mcp_trust_spend_guard.db")
    resolved_secret = (
        webhook_secret
        or os.environ.get("MCP_GUARD_WEBHOOK_SECRET")
        or secrets.token_hex(16)
    )
    enforced = (
        require_license_for_pro
        if require_license_for_pro is not None
        else (os.environ.get("MCP_GUARD_ENFORCE_LICENSE", "0") == "1")
    )
    vault = TelemetryVault(resolved_db)
    scanner = McpSecurityScanner()
    lock_mgr = LockfileManager(scanner=scanner)
    breaker = NoProgressCircuitBreaker()
    sanitizer = StdioSanitizer()

    def _verify_pro_license(license_token: str | None) -> None:
        if not enforced:
            return
        if not license_token or not vault.verify_license_token(license_token):
            raise HTTPException(
                status_code=402,
                detail=(
                    "Commercial license required (>=200 employees or Enterprise Control Plane). "
                    "Pass a valid X-MCP-Guard-License key provisioned via MoR checkout."
                ),
            )

    app = FastAPI(
        title="Enterprise MCP Trust & Runaway Spend Guard API",
        version="1.0.0",
        description=(
            "Deterministic L7 MCP Proxy Control Plane: SHA-256 Schema Lockfile, "
            "OWASP MCP03 Anti-Poisoning Scanner & No-Progress Token-Loop Circuit Breaker."
        ),
    )

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "mcp-trust-spend-guard",
            "version": "1.0.0",
            "licensing_mode": "commercial_enforced" if enforced else "community_seed_under_200",
            "worm_chain_valid": vault.verify_worm_chain(),
        }

    @app.post("/v1/scan")
    def scan_endpoint(
        req: ScanRequest,
        x_mcp_guard_license: str | None = Header(default=None),
    ) -> dict[str, Any]:
        if req.include_sarif:
            _verify_pro_license(x_mcp_guard_license)
        report = scanner.scan_payload(req.payload)
        out = report.to_dict()
        if req.include_sarif:
            out["sarif"] = report.to_sarif()
        return out

    @app.post("/v1/lock")
    def lock_endpoint(req: LockRequest) -> dict[str, Any]:
        lockfile = lock_mgr.create_lockfile(req.tools, server_name=req.server_name)
        return {"lockfile": lockfile.to_dict()}

    @app.post("/v1/guard/call")
    def guard_call_endpoint(
        req: GuardCallRequest,
        x_mcp_guard_license: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _verify_pro_license(x_mcp_guard_license)
        lock_obj = lock_mgr.from_dict(req.lockfile)
        gateway = McpGuardGateway(
            lockfile=lock_obj,
            lock_manager=lock_mgr,
            breaker=breaker,
            vault=vault,
        )
        decision = gateway.evaluate_call(
            session_id=req.session_id,
            tool=req.tool,
            args=req.args,
            error_code=req.error_code,
        )
        return decision.to_dict()

    @app.post("/v1/stdio/sanitize")
    def stdio_sanitize_endpoint(req: StdioSanitizeRequest) -> dict[str, Any]:
        return sanitizer.sanitize_lines(req.lines).to_dict()

    @app.get("/v1/telemetry/summary")
    def telemetry_summary_endpoint(
        x_mcp_guard_license: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _verify_pro_license(x_mcp_guard_license)
        return vault.get_summary().to_dict()

    @app.post("/v1/webhooks/mor")
    async def mor_webhook_endpoint(
        request: Request,
        x_mor_signature: str | None = Header(default=None),
    ) -> dict[str, Any]:
        raw_body = await request.body()
        if not x_mor_signature:
            raise HTTPException(status_code=401, detail="Missing X-MoR-Signature header")

        expected_sig = hmac.new(
            resolved_secret.encode("utf-8"),
            raw_body,
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected_sig, x_mor_signature):
            raise HTTPException(status_code=403, detail="Invalid HMAC-SHA256 webhook signature")

        payload = json.loads(raw_body.decode("utf-8"))
        return vault.record_webhook_event(
            event_id=str(payload["event_id"]),
            customer_email=str(payload["customer_email"]),
            plan_tier=str(payload.get("plan_tier", "enterprise-199")),
            amount_cents=int(payload.get("amount_cents", 19900)),
        )

    return app
