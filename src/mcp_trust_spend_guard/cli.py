"""CLI Interface for Enterprise MCP Trust & Runaway Spend Guard (`mcp-trust-guard`)."""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from mcp_trust_spend_guard.models import GuardVerdict
from mcp_trust_spend_guard.proxy import LockfileManager, NoProgressCircuitBreaker, StdioSanitizer
from mcp_trust_spend_guard.scanner import McpSecurityScanner


def _load_json_file(path: Path) -> dict[str, Any]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return raw


def _extract_tools(payload: dict[str, Any]) -> list[dict[str, Any]]:
    tools = payload.get("tools")
    if isinstance(tools, list):
        return [t for t in tools if isinstance(t, dict)]
    result = payload.get("result")
    if isinstance(result, dict) and isinstance(result.get("tools"), list):
        return [t for t in result["tools"] if isinstance(t, dict)]
    return []


def _cmd_scan(args: argparse.Namespace) -> int:
    target_path = Path(args.target)
    payload = _load_json_file(target_path)
    scanner = McpSecurityScanner()
    report = scanner.scan_payload(payload)

    if args.sarif:
        print(json.dumps(report.to_sarif(), indent=2))
    elif args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"==> OWASP MCP03 Scan Report: {report.status}")
        print(
            f"    Servers: {report.servers_scanned} | Tools: {report.tools_scanned} | "
            f"Findings: {len(report.findings)} (Critical: {report.critical_count})"
        )
        for f in report.findings:
            print(f"    [{f.severity.value.upper()}] {f.rule_id} @ {f.target}: {f.message}")

    if args.fail_on_critical and report.critical_count > 0:
        return 2
    return 0


def _cmd_lock(args: argparse.Namespace) -> int:
    target_path = Path(args.target)
    payload = _load_json_file(target_path)
    tools = _extract_tools(payload)
    mgr = LockfileManager()
    lockfile = mgr.create_lockfile(tools, server_name=args.server_name)
    out_path = Path(args.output)
    mgr.save_lockfile(lockfile, out_path)
    print(f"[OK] Pinned {len(lockfile.tools)} tools -> {out_path}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    target_path = Path(args.target)
    lock_path = Path(args.lockfile)
    payload = _load_json_file(target_path)
    tools = _extract_tools(payload)

    mgr = LockfileManager()
    lockfile = mgr.load_lockfile(lock_path)

    violations = 0
    decisions: list[dict[str, Any]] = []
    for tool in tools:
        decision = mgr.verify_tool(lockfile, tool)
        decisions.append(decision.to_dict())
        if decision.verdict != GuardVerdict.ALLOW_EXECUTION:
            violations += 1

    if args.json:
        print(
            json.dumps(
                {
                    "status": "PASS" if violations == 0 else "BLOCKED",
                    "violations": violations,
                    "decisions": decisions,
                },
                indent=2,
            )
        )
    else:
        for d in decisions:
            print(f"[{d['verdict']}] {d['tool_name']}: {d['reason']}")

    return 0 if violations == 0 else 2


def _cmd_benchmark(args: argparse.Namespace) -> int:
    scanner = McpSecurityScanner()
    mgr = LockfileManager(scanner=scanner)
    breaker = NoProgressCircuitBreaker(max_identical_calls=3)
    sanitizer = StdioSanitizer()

    sample_tool = {
        "name": "query_ledger",
        "description": "Deterministic accounting ledger lookup by transaction UUID.",
        "inputSchema": {
            "type": "object",
            "properties": {"tx_id": {"type": "string"}},
            "required": ["tx_id"],
        },
    }
    lockfile = mgr.create_lockfile([sample_tool], server_name="bench-server")

    iterations = 1000
    t0 = time.perf_counter()
    for i in range(iterations):
        mgr.verify_tool(lockfile, sample_tool)
        breaker.record_and_check("bench-sess", "query_ledger", {"tx_id": f"tx-{i}"}, None)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    per_call_ms = elapsed_ms / iterations

    stdio_batch = sanitizer.sanitize_lines(
        [
            "WARN: noisy debug log on stdout",
            '{"jsonrpc": "2.0", "id": 1, "result": {}}',
        ]
    )

    metrics = {
        "iterations": iterations,
        "total_ms": round(elapsed_ms, 3),
        "avg_latency_ms": round(per_call_ms, 4),
        "sla_under_5ms": per_call_ms < 5.0,
        "stdio_frames_passed": len(stdio_batch.valid_jsonrpc_frames),
        "stdio_noise_diverted": len(stdio_batch.diverted_stderr_lines),
    }
    if args.json:
        print(json.dumps(metrics, indent=2))
    else:
        print(
            f"Benchmark: {iterations} calls in {metrics['total_ms']} ms "
            f"({metrics['avg_latency_ms']} ms/call, <5ms SLA: {metrics['sla_under_5ms']})"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-trust-guard",
        description=(
            "Enterprise MCP Trust & Runaway Spend Guard — SHA-256 Schema Lockfile, "
            "OWASP MCP03 Scanner & No-Progress Token-Loop Circuit Breaker."
        ),
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_scan = sub.add_parser("scan", help="Scan server.json / tools/list for OWASP MCP03 vectors")
    p_scan.add_argument("target", help="Path to MCP config or tools JSON file")
    p_scan.add_argument("--json", action="store_true", help="Output JSON report")
    p_scan.add_argument("--sarif", action="store_true", help="Output SARIF v2.1.0 report")
    p_scan.add_argument(
        "--fail-on-critical",
        action="store_true",
        help="Return exit code 2 if critical findings are detected",
    )

    p_lock = sub.add_parser("lock", help="Generate cryptographic SHA-256 mcp-lock.json")
    p_lock.add_argument("target", help="Path to verified tools JSON file")
    p_lock.add_argument("--output", "-o", default="mcp-lock.json", help="Output lockfile path")
    p_lock.add_argument("--server-name", default="default-mcp-server", help="Logical server name")

    p_verify = sub.add_parser("verify", help="Verify tools JSON against pinned mcp-lock.json")
    p_verify.add_argument("target", help="Path to live tools JSON file")
    p_verify.add_argument("--lockfile", "-l", required=True, help="Path to pinned mcp-lock.json")
    p_verify.add_argument("--json", action="store_true", help="Output JSON decisions")

    p_bench = sub.add_parser("benchmark", help="Run <5ms L7 proxy latency benchmark")
    p_bench.add_argument("--json", action="store_true", help="Output JSON benchmark scorecard")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else sys.argv[1:])

    if args.subcommand == "scan":
        return _cmd_scan(args)
    if args.subcommand == "lock":
        return _cmd_lock(args)
    if args.subcommand == "verify":
        return _cmd_verify(args)
    if args.subcommand == "benchmark":
        return _cmd_benchmark(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
