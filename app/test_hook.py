#!/usr/bin/env python3
"""Tests for the PreToolUse hook: secret-file blocking (Read + Bash) and dev-server masking.
Runs the hook as a subprocess with real tool-call JSON. Run: python3 test_hook.py"""
import importlib.util
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
HOOK = os.path.join(HERE, "hooks", "tokenwall-pretooluse.py")
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {detail}" if detail else ""))


def run(payload, cwd=HERE):
    out = subprocess.run([sys.executable, HOOK], input=json.dumps(payload).encode(),
                         stdout=subprocess.PIPE, cwd=cwd, timeout=10).stdout.decode().strip()
    return json.loads(out) if out else None


def read(path):
    return run({"tool_name": "Read", "tool_input": {"file_path": path}})


def bash(cmd):
    return run({"tool_name": "Bash", "tool_input": {"command": cmd}})


def is_deny(r):
    return r and r.get("hookSpecificOutput", {}).get("permissionDecision") == "deny"


def rewritten(r):
    return (r or {}).get("hookSpecificOutput", {}).get("updatedInput", {}).get("command")


# --- Read tool: secret files denied, normal files untouched ---
for sec in (".env", ".env.local", "packages/api/.env.production", "config/credentials.json",
            "secrets.yaml", "deploy/id_rsa", "certs/server.pem", "app.key", "~/.aws/credentials",
            "/home/me/.npmrc"):
    check(f"Read {sec} denied", is_deny(read(sec)))

for ok in ("src/app.ts", "package.json", "README.md", "logs/api.log", "data/export.csv",
           ".ssh/known_hosts", ".env.example"):
    check(f"Read {ok} allowed", read(ok) is None, str(read(ok)))

# --- Bash: reading a secret file's contents is denied ---
for cmd in ("cat .env", "grep KEY .env.local", "head -n5 packages/api/.env",
            "source .env", "export $(cat .env)", "less certs/server.pem", "base64 app.key"):
    check(f"Bash `{cmd}` denied", is_deny(bash(cmd)), str(bash(cmd)))

# --- Bash: these must NOT be denied ---
check("Bash `rm .env` not denied (not a read)", not is_deny(bash("rm .env")))
# a secret NAME merely mentioned (commit message, echo, heredoc) must NOT be blocked
check("commit msg mentioning .env not denied",
      not is_deny(bash('git commit -m "hook now blocks reads of .env and keys"')))
check("echo mentioning .env not denied", not is_deny(bash('echo "remember to set your .env file"')))
check("heredoc body mentioning .env not denied",
      not is_deny(bash("cat <<'EOF'\nupdate the .env docs\nEOF")))
check("Bash `cat app.log` not touched", bash("cat app.log") is None)
check("Bash `git log` not touched", bash("git log") is None)
check("Bash `cat package.json` not touched", bash("cat package.json") is None)

# --- Bash: dev-server masking still works alongside the new logic ---
r = bash("cd packages/backend/api && yarn start > /tmp/edg234_api.log 2>&1 &")
check("yarn start rewritten", rewritten(r) and "tokenwall-maskstream" in rewritten(r), str(rewritten(r)))
check("redirect preserved", rewritten(r) and "/tmp/edg234_api.log" in rewritten(r))
r2 = bash("node server.js")
check("node server.js rewritten", rewritten(r2) and "tokenwall-maskstream" in rewritten(r2))
check("export NODE_ENV not a false secret-deny",
      not is_deny(bash("export NODE_ENV=prod && yarn start")))

# --- allow_files config relaxes the block (unit: _is_secret with an allow regex) ---
spec = importlib.util.spec_from_file_location("hook", HOOK)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
check("_is_secret(.env) true by default", mod._is_secret(".env", [], []))
check("allow_files exempts .env", not mod._is_secret(".env", [], mod._compile([r"\.env$"])))
check("block_files extends (adds *.secret)", mod._is_secret("x.secret", mod._compile([r"\.secret$"]), []))

print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
