#!/usr/bin/env bash
# Keep the distributed plugin's bundled files in sync with the canonical sources.
# The masker, hook and MCP proxy live in app/ (where the tests import them) and the field rules in
# core/; the plugin ships self-contained copies under lib/. Run this after editing any source.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
LIB="$REPO/plugin/tokenwall/lib"
cp "$REPO/app/tokenwall-maskstream.py"        "$LIB/tokenwall-maskstream.py"
cp "$REPO/app/hooks/tokenwall-pretooluse.py"  "$LIB/tokenwall-pretooluse.py"
cp "$REPO/app/hooks/tokenwall-setup.py"       "$LIB/tokenwall-setup.py"
cp "$REPO/app/tokenwall-mcp.py"               "$LIB/tokenwall-mcp.py"
cp "$REPO/core/mask-rules.json"             "$LIB/mask-rules.json"
echo "synced plugin/tokenwall/lib/ from app/ + core/"
