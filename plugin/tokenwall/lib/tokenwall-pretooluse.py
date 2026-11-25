#!/usr/bin/env python3
"""Claude Code PreToolUse hook — Tokenwall for coding agents. Two jobs:

1) MASK dev-server output. PostToolUse can't rewrite tool output, but PreToolUse CAN rewrite the Bash
   command (hookSpecificOutput.updatedInput), so we append `| tokenwall-maskstream` to long-running
   dev-server / runner commands (yarn/npm/pnpm start|dev|serve, nest, nodemon, ts-node/tsx, node,
   next, vite). One masker runs for the whole process; log reads afterwards see masked content.

2) BLOCK reads of secret files. A plain "don't read .env" instruction isn't enforced — the agent
   can still Read/cat it, leaking DB passwords & API keys to the AI platform. Native Read output
   can't be masked (PostToolUse is read-only), so for secret files we DENY the call outright, on
   both the Read tool and Bash (cat/grep/head/… .env). Everything else is left untouched.

Matcher must cover both tools: {"matcher":"Bash|Read", ...}. Config (~/.tokenwall/config.json or a
project .tokenwall.json) may extend/relax the secret list: {"block_files":[...regex], "allow_files":[...]}.
"""
import json
import os
import re
import sys


def _masker_cmd():
    """How to invoke the masker in rewritten commands. Prefer a bundled sibling script (plugin /
    install layout: tokenwall-maskstream.py next to this hook, or ../tokenwall-maskstream.py) via
    `python3 /abs/path` so no PATH setup is needed; else fall back to the `tokenwall-maskstream`
    command if the user put it on PATH."""
    here = os.path.dirname(os.path.realpath(__file__))
    for cand in (os.path.join(here, "tokenwall-maskstream.py"),
                 os.path.join(here, "..", "tokenwall-maskstream.py")):
        cand = os.path.normpath(cand)
        if os.path.exists(cand):
            return f'python3 "{cand}"'
    return "tokenwall-maskstream"


MASKER = _masker_cmd()
_MARK = "tokenwall-maskstream"        # identifies a command we've already rewritten (idempotency)

# dev-server / runner starts (long-running, output worth masking)
_START = re.compile(
    r"\b(?:yarn|npm|pnpm|npx|bun)\b[^|&;]*\b(?:start|dev|serve)\b"   # yarn ... start/dev (same segment)
    r"|\b(?:nest|nodemon|ts-node|tsx|next|vite)\b"                   # common dev runners
    r"|\bnode\s+\S+\.(?:js|ts|mjs|cjs)\b",                           # node server.js
    re.IGNORECASE,
)

# secret files whose CONTENTS must never reach the AI (values, not just names)
_SECRET = re.compile(
    r"(?:^|/)\.env(?:\.(?!example|sample|template|dist|md)[\w.-]+)?$"   # .env/.env.local, NOT .env.example
    r"|(?:^|/)\.?(?:secrets?|credentials?)(?:\.[\w-]+)?$"
    r"|\.(?:pem|key|p12|pfx|keystore|jks)$"            # private keys / keystores
    r"|(?:^|/)id_(?:rsa|ed25519|ecdsa|dsa)(?:\.pub)?$"
    r"|(?:^|/)\.(?:npmrc|pypirc|netrc|pgpass)$"
    r"|(?:^|/)\.aws/credentials$"
    r"|(?:^|/)\.ssh/(?!known_hosts|config$)",          # ~/.ssh/* except known_hosts/config
    re.IGNORECASE,
)
# commands that would surface a file's contents to the agent
_READ_VERB = re.compile(
    r"\b(?:cat|bat|tac|grep|egrep|fgrep|rg|ag|ack|head|tail|less|more|most|nl|"
    r"strings|xxd|od|hexdump|base64|openssl|awk|sed|cut|sort|uniq|dd|jq|yq|"
    r"source|print(?:f|env)?|export)\b|<\s*[^<]|\.\s+\S",
    re.IGNORECASE,
)


def _load_cfg():
    for p in (os.path.join(os.getcwd(), ".tokenwall.json"),
              os.path.expanduser("~/.tokenwall/config.json")):
        try:
            if os.path.exists(p):
                return json.load(open(p))
        except (OSError, json.JSONDecodeError):
            continue
    return {}


def _compile(pats):
    out = []
    for p in pats or []:
        try:
            out.append(re.compile(p, re.IGNORECASE))
        except re.error:
            pass
    return out


def _strip_noise(cmd):
    """Drop heredoc bodies and quoted strings before scanning for secret-file reads, so a command
    that merely MENTIONS a secret name (a commit message, an echo, a heredoc) isn't mistaken for
    reading one. Only an unquoted operand like `cat .env` should trip the block."""
    cmd = re.sub(r"<<-?\s*['\"]?\w+[\s\S]*", " ", cmd)   # heredoc marker + everything after it
    cmd = re.sub(r"'[^']*'", " ", cmd)                   # single-quoted strings
    cmd = re.sub(r'"[^"]*"', " ", cmd)                   # double-quoted strings
    return cmd


def _is_secret(path, extra_block, allow):
    if not path:
        return False
    norm = path.replace("\\", "/")
    if any(r.search(norm) for r in allow):
        return False
    return bool(_SECRET.search(norm)) or any(r.search(norm) for r in extra_block)


def _deny(reason):
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }}))


_WHY = ("Tokenwall blocked reading {what} — it's a secret file whose contents (DB passwords, API keys) "
        "must not reach the AI. Ask the human for the specific value, or use the names only. "
        "To allow, add it to allow_files in ~/.tokenwall/config.json.")


def main():
    try:
        data = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        return                                   # malformed -> no change
    tool = data.get("tool_name")
    ti = data.get("tool_input", {}) or {}
    cfg = _load_cfg()
    extra_block = _compile(cfg.get("block_files"))
    allow = _compile(cfg.get("allow_files"))

    if tool == "Read":                           # native read: can't mask output -> deny secrets
        if _is_secret(ti.get("file_path", ""), extra_block, allow):
            _deny(_WHY.format(what=os.path.basename(ti.get("file_path", "")) or "the file"))
        return

    if tool != "Bash":
        return
    cmd = ti.get("command", "")
    if not cmd or _MARK in cmd:
        return

    # (2) block a Bash command that would read a secret file's contents (scan with quoted strings /
    #     heredoc bodies stripped, so `git commit -m "... .env ..."` and `cat <<EOF…` don't trip it)
    scan = _strip_noise(cmd)
    if _READ_VERB.search(scan):
        for tokmatch in re.finditer(r"[~\w./-]*\.[\w./-]+|[~\w./-]*/[~\w./-]+", scan):
            if _is_secret(tokmatch.group(0), extra_block, allow):
                _deny(_WHY.format(what=tokmatch.group(0)))
                return

    # (1) mask dev-server output
    if not _START.search(cmd):
        return                                   # not a dev-server start -> leave it
    if re.search(r"\|\s*\S", cmd):
        return                                   # already piped (grep/masker/...) -> don't touch
    #   `yarn start > /tmp/log 2>&1 &`  ->  `yarn start 2>&1 | tokenwall-maskstream > /tmp/log &`
    #   `cd x && yarn start`            ->  `cd x && yarn start 2>&1 | tokenwall-maskstream`
    red = re.search(r"(?:\s+2>&1)?\s*(&?>{1,2})\s*(\S+)(?:\s+2>&1)?(\s*&)?\s*$", cmd)
    if red:                                      # redirect to a file -> pipe before the redirect
        before = cmd[:red.start()].rstrip()
        new_cmd = f"{before} 2>&1 | {MASKER} {red.group(1)} {red.group(2)}{red.group(3) or ''}"
    else:                                        # no redirect -> just append the pipe
        new_cmd = f"{cmd} 2>&1 | {MASKER}"
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "allow",
        "updatedInput": {**ti, "command": new_cmd},
    }}))


if __name__ == "__main__":
    main()
