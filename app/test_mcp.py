#!/usr/bin/env python3
"""Tests for tokenwall-mcp (the MCP masking proxy). Spawns the proxy in front of fake_mcp.py, drives a
real JSON-RPC exchange over stdio, and checks: protocol messages pass through untouched; tool-call /
resource-read results are masked by the shared engine (golden tokens, DEFAULT-DENY field policy).
Zero external deps. Run: python3 test_mcp.py"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {detail}" if detail else ""))


def run(requests, level="standard", cfg=None):
    """Pipe the JSON-RPC requests through `tokenwall-mcp -- python3 fake_mcp.py`; return response dicts
    keyed by id. HOME is a throwaway dir so we don't touch the real ~/.tokenwall."""
    home = tempfile.mkdtemp(prefix="tokenwall-mcp-test-")
    env = dict(os.environ, HOME=home)
    conf = dict(cfg or {})
    if level != "standard":
        conf["level"] = level
    if conf:
        os.makedirs(os.path.join(home, ".tokenwall"), exist_ok=True)
        json.dump(conf, open(os.path.join(home, ".tokenwall", "config.json"), "w"))
    proc = subprocess.run(
        [sys.executable, os.path.join(HERE, "tokenwall-mcp.py"), "--",
         sys.executable, os.path.join(HERE, "fake_mcp.py")],
        input="".join(json.dumps(r) + "\n" for r in requests).encode(),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=30)
    out = {}
    for line in proc.stdout.decode().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
            if "id" in msg:
                out[msg["id"]] = msg
        except ValueError:
            pass
    return out


REQS = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "query", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": "file://notes.txt"}},
]
r = run(REQS)

# 1) protocol messages pass through UNTOUCHED
check("initialize untouched", r.get(1, {}).get("result", {}).get("serverInfo", {}).get("name") == "fake")
check("tools/list schema intact",
      r.get(2, {}).get("result", {}).get("tools", [{}])[0].get("name") == "query")

# 2) tools/call text result (DB rows as JSON) is masked by DEFAULT-DENY field policy
txt = r.get(3, {}).get("result", {}).get("content", [{}])[0].get("text", "")
rows = json.loads(txt)
row = rows[0]
check("customerName masked (golden)", row["customerName"] == "⟦ENTITY-PII-3ab3a8c0⟧", row.get("customerName"))
check("email masked", row["email"].startswith("⟦ENTITY-PII-"))
check("phone masked", row["phone"].startswith("⟦ENTITY-PII-"))
check("customerId masked (ids are PII)", row["customerId"].startswith("⟦ENTITY-PII-"))
check("therapistName masked", row["therapistName"].startswith("⟦ENTITY-PII-"))
check("appointmentDate KEPT", row["appointmentDate"] == "2026-11-24")
check("serviceName KEPT (descriptive)", row["serviceName"] == "Deep Tissue")
check("status KEPT", row["status"] == "booked")
check("amount KEPT", row["amount"] == 120)

# 3) structuredContent masked too, consistently (same token for Maria)
sc = r.get(3, {}).get("result", {}).get("structuredContent", {})
check("structuredContent masked", sc.get("rows", [{}])[0].get("customerName") == "⟦ENTITY-PII-3ab3a8c0⟧")

# 4) resources/read free-text result masked (name + phone), prose preserved
notes = r.get(4, {}).get("result", {}).get("contents", [{}])[0].get("text", "")
check("resource name masked", "⟦ENTITY-PII-3ab3a8c0⟧" in notes, notes)
check("resource phone masked", "415-555-0137" not in notes, notes)
check("resource prose kept", "reminder" in notes and "booking" in notes, notes)

# 5) level=off is a pure passthrough (no masking)
r_off = run(REQS, level="off")
off_txt = r_off.get(3, {}).get("result", {}).get("content", [{}])[0].get("text", "")
check("level=off leaves data raw", "Maria Hernandez" in off_txt, off_txt[:80])

# 6) per-field config overrides the default policy
r_cfg = run(REQS, cfg={"mask_fields": ["serviceName"], "keep_fields": ["customerId"]})
row_cfg = json.loads(r_cfg.get(3, {}).get("result", {}).get("content", [{}])[0].get("text", "{}"))[0]
check("mask_fields force-masks a normally-kept field", row_cfg["serviceName"].startswith("⟦ENTITY-PII-"),
      row_cfg.get("serviceName"))
check("keep_fields force-keeps a normally-masked field", row_cfg["customerId"] == "cus_8821",
      row_cfg.get("customerId"))
check("other fields unchanged by overrides", row_cfg["customerName"] == "⟦ENTITY-PII-3ab3a8c0⟧")

print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
