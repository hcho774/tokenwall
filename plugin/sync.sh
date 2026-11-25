#!/usr/bin/env bash
# Keep the distributed plugin's bundled files in sync with the canonical sources.
# The masker, hook and MCP proxy live in app/ (where the tests import them) and the field rules in
# core/; the plugin ships self-contained copies under lib/. Run this after editing any source.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
LIB="$REPO/plugin/airlock/lib"
cp "$REPO/app/airlock-maskstream.py"        "$LIB/airlock-maskstream.py"
cp "$REPO/app/hooks/airlock-pretooluse.py"  "$LIB/airlock-pretooluse.py"
cp "$REPO/app/hooks/airlock-setup.py"       "$LIB/airlock-setup.py"
cp "$REPO/app/airlock-mcp.py"               "$LIB/airlock-mcp.py"
cp "$REPO/core/mask-rules.json"             "$LIB/mask-rules.json"
echo "synced plugin/airlock/lib/ from app/ + core/"
