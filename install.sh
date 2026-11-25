#!/usr/bin/env bash
# Tokenwall installer (no-plugin path) — local PII masking for AI coding agents.
#
# Claude Code users: DON'T need this — install the plugin instead (zero shell, zero PATH):
#     /plugin marketplace add hcho774/tokenwall
#     /plugin install tokenwall
# This script is for other agents (Cursor, etc.) or a manual Claude Code setup. It is intentionally
# light: the masker is ONE stdlib Python file — no venv, no Presidio, no model download, nothing to
# compile. Runs in seconds. Safe to re-run; backs up ~/.claude/settings.json.
#
#   ./install.sh                 # install / update
#   ./install.sh --uninstall     # remove (restores the settings backup)
set -euo pipefail

REPO="$(cd "$(dirname "$0")" && pwd)"
A="$HOME/.tokenwall"
BIN="$A/bin"
SETTINGS="$HOME/.claude/settings.json"
HOOK="$BIN/tokenwall-pretooluse.py"        # hook + masker live side by side so the hook finds it

say() { printf '  %s\n' "$*"; }

uninstall() {
  say "removing Tokenwall hook from Claude Code settings…"
  if [ -f "$SETTINGS" ]; then
    python3 - "$SETTINGS" <<'PY'
import json, sys
p = sys.argv[1]
try:
    d = json.load(open(p))
except Exception:
    sys.exit(0)
pre = d.get("hooks", {}).get("PreToolUse", [])
d.setdefault("hooks", {})["PreToolUse"] = [
    e for e in pre
    if not any("tokenwall" in h.get("command", "") for h in e.get("hooks", []))
]
json.dump(d, open(p, "w"), indent=2)
PY
  fi
  rm -rf "$A" 2>/dev/null || true
  for d in /opt/homebrew/bin /usr/local/bin "$HOME/.local/bin"; do
    rm -f "$d/tokenwall-maskstream" "$d/tokenwall-mcp" 2>/dev/null || true
  done
  say "done. (left ~/.claude/settings.json.tokenwall-bak if you want it)"
  exit 0
}
[ "${1:-}" = "--uninstall" ] && uninstall

echo "Tokenwall — local PII masking for AI coding agents  (lightweight, no dependencies)"
command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 is required (comes with macOS)."; exit 1; }

# 1) drop the files (masker + hook + MCP proxy + field rules) — stdlib only, nothing to build
say "1/3  installing the masker, hook and MCP proxy…"
mkdir -p "$BIN"
cp "$REPO/app/tokenwall-maskstream.py" "$BIN/tokenwall-maskstream.py"
cp "$REPO/app/tokenwall-mcp.py"        "$BIN/tokenwall-mcp.py"
cp "$REPO/core/mask-rules.json"      "$BIN/mask-rules.json"
cp "$REPO/app/hooks/tokenwall-pretooluse.py" "$HOOK"

# 2) convenience commands on PATH: tokenwall-maskstream (… | --unmask) and tokenwall-mcp (wrap a DB MCP)
say "2/3  adding the tokenwall-maskstream / tokenwall-mcp commands to your PATH…"
for tool in tokenwall-maskstream tokenwall-mcp; do
  cat > "$BIN/$tool" <<EOF
#!/bin/sh
exec python3 "$BIN/$tool.py" "\$@"
EOF
  chmod +x "$BIN/$tool"
done
LINKED=""
for d in /opt/homebrew/bin /usr/local/bin "$HOME/.local/bin"; do
  if [ -d "$d" ] && [ -w "$d" ]; then
    ln -sf "$BIN/tokenwall-maskstream" "$d/tokenwall-maskstream"
    ln -sf "$BIN/tokenwall-mcp" "$d/tokenwall-mcp"
    LINKED="$d"; break
  fi
done
[ -z "$LINKED" ] && { mkdir -p "$HOME/.local/bin"; \
  ln -sf "$BIN/tokenwall-maskstream" "$HOME/.local/bin/tokenwall-maskstream"; \
  ln -sf "$BIN/tokenwall-mcp" "$HOME/.local/bin/tokenwall-mcp"; LINKED="$HOME/.local/bin"; }

# default config (don't clobber an existing one)
[ -f "$A/config.json" ] || cat > "$A/config.json" <<'JSON'
{ "level": "standard", "keep": ["EDG-\\d+"], "mask": [], "reversible": true }
JSON

# 3) wire the Claude Code hook (merge into settings.json, with a backup)
say "3/3  wiring the Claude Code hook…"
mkdir -p "$(dirname "$SETTINGS")"
[ -f "$SETTINGS" ] || echo '{}' > "$SETTINGS"
cp "$SETTINGS" "$SETTINGS.tokenwall-bak"
python3 - "$SETTINGS" "$HOOK" <<'PY'
import json, sys
p, hook = sys.argv[1], sys.argv[2]
d = json.load(open(p))
cmd = 'python3 "%s"' % hook
hooks = d.setdefault("hooks", {}).setdefault("PreToolUse", [])
if not any(any("tokenwall-pretooluse" in h.get("command", "") for h in e.get("hooks", []))
           for e in hooks if isinstance(e, dict)):
    hooks.append({"matcher": "Bash|Read", "hooks": [{"type": "command", "command": cmd}]})
json.dump(d, open(p, "w"), indent=2)
json.load(open(p))   # validate
PY

echo
echo "  ✓ Tokenwall installed (took seconds, no dependencies)."
printf '    masker:  %s/tokenwall-maskstream\n' "$LINKED"
printf '    config:  %s/config.json   (level: standard | strict | off)\n' "$A"
echo
echo "  From here, just develop with your AI agent as usual. When it starts a dev server"
echo "  (yarn start / nest / vite / node …), the hook silently pipes the output through the"
echo "  masker, so the agent only ever sees ⟦tokens⟧ — real names/emails/phones never reach the"
echo "  AI. You still read real values locally:   tail -f /tmp/your.log | tokenwall-maskstream --unmask"
echo
echo "  Also mask DB / browser MCP results: prefix that server's command in your .mcp.json with"
echo '  "tokenwall-mcp --", e.g.  "command":"tokenwall-mcp","args":["--","npx","-y","@modelcontextprotocol/server-postgres","$URL"]'
echo
echo "  (Prose-heavy masking with NER is optional and NOT installed by default — add later if needed.)"
case ":$PATH:" in *":$LINKED:"*) : ;; *) echo "  NOTE: add $LINKED to your PATH.";; esac
echo "  Open a NEW agent session (or run /hooks) so Claude Code picks up the hook."
