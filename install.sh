#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
echo "==> Installing mcp-spendguard (editable PEP 517/621 mode)..."
python3 -m pip install -e .
echo "==> Running <5ms L7 proxy verification benchmark..."
mcp-spendguard benchmark --json
echo "[OK] mcp-spendguard installed successfully."
