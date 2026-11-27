#!/usr/bin/env python3
"""tokenwall-mcp — a transparent MCP masking proxy (Tokenwall for coding agents, channel #2).

Put it in front of ANY stdio MCP server (postgres, playwright, filesystem, …). It relays JSON-RPC
both ways unchanged, EXCEPT it masks PII in tool-call / resource-read RESULTS before they reach the
agent — so DB rows, scraped pages and file contents arrive at the AI platform as ⟦tokens⟧, never
real names/emails/phones. The hook (channel #1) already covers terminal/log stdout; this covers the
MCP tool-result channel the hook can't see (an agent querying your prod DB via a Postgres MCP).

Tokens are the SAME content-keyed scheme as the rest of Tokenwall, so "Maria Hernandez" in a DB row
masks to the exact token it gets in your logs — events correlate across channels. The token->value
map stays local (~/.tokenwall/stream-map.json) so only you can unmask.

Wrap your existing MCP by prefixing its command with `tokenwall-mcp --`:

  BEFORE  "postgres": {"command":"npx","args":["-y","@modelcontextprotocol/server-postgres","$URL"]}
  AFTER   "postgres": {"command":"tokenwall-mcp",
                       "args":["--","npx","-y","@modelcontextprotocol/server-postgres","$URL"]}

Everything after `--` is the real downstream server; tokenwall-mcp spawns it and proxies it.

Zero dependencies (stdlib only). Honors ~/.tokenwall/config.json / .tokenwall.json (level, keep, mask):
masks DB-style JSON by DEFAULT-DENY field policy (keep dates/amounts/counts/status/descriptive
names; mask identities, ids, emails, free text), and free-text results with regex + field detection.
"""
import importlib.util
import json
import os
import re
import subprocess
import sys
import threading

_HERE = os.path.dirname(os.path.realpath(__file__))


def _find(name, extra=()):
    for d in (_HERE, os.path.join(_HERE, ".."), os.path.join(_HERE, "..", "app"),
              os.path.join(_HERE, "..", "core")) + tuple(os.path.join(_HERE, e) for e in extra):
        p = os.path.normpath(os.path.join(d, name))
        if os.path.exists(p):
            return p
    return None


def _load_masker():
    p = _find("tokenwall-maskstream.py")
    if not p:
        sys.stderr.write("tokenwall-mcp: cannot find tokenwall-maskstream.py (shared engine)\n")
        sys.exit(2)
    spec = importlib.util.spec_from_file_location("tokenwall_maskstream", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


MS = _load_masker()        # shared token scheme + text masking (regex/KV/strict/stopwords)


def _normk(k):
    return "".join(c for c in str(k).lower() if c.isalnum())


def _load_rules():
    p = _find("mask-rules.json")
    if not p:
        return set(), set(), set(), (), ()
    try:
        r = json.load(open(p))
    except (OSError, json.JSONDecodeError):
        return set(), set(), set(), (), ()
    return ({_normk(k) for k in r.get("core_keep", [])},
            {_normk(k) for k in r.get("descriptive_keep", [])},
            {_normk(k) for k in r.get("keep_name_bases", [])},
            tuple(r.get("keep_suffix", [])),
            tuple(r.get("suffix_block", [])))


_CORE, _DESC, _BASES, _SUF, _BLK = _load_rules()
_MASK_FIELDS, _KEEP_FIELDS = set(), set()        # per-user overrides, set from config in main()


def _keep_field(nk, desc=True):
    """DEFAULT-DENY field policy (identical to the Data tab / mask_service._keep_field): show a field
    only if it's a known non-personal analysis dimension — CORE (dates/amounts/counts/status), a safe
    analysis suffix (~Date/~Status/~Type, not birth/dob), or DESCRIPTIVE (product/room/service names,
    categories, places). Everything else (names, emails, ids, free text, unknown) is masked. User
    config wins: keep_fields always show, mask_fields always mask (match on the normalized key)."""
    if nk in _KEEP_FIELDS:                        # user override: always keep this field
        return True
    if nk in _MASK_FIELDS:                        # user override: always mask this field
        return False
    if nk in _CORE:
        return True
    if nk.endswith(_SUF) and not any(b in nk for b in _BLK):
        return True
    if desc:
        if nk in _DESC:
            return True
        if nk.endswith("name") and nk[:-4] in _BASES:
            return True
    return False


def _mask_text(text, mapping, rev, mask_res, keep_res):
    """Free-text / log result: same per-line masking as tokenwall-maskstream (KV + regex + strict)."""
    out = []
    for line in text.split("\n"):
        vals = []
        for m in MS._KV.finditer(line):
            v = m.group(1) or m.group(2) or m.group(3)
            if v:
                vals.append(v.strip())
        for r in mask_res:
            vals += [m.group(0) for m in r.finditer(line)]
        for r in MS._PII:
            vals += [m.group(0) for m in r.finditer(line)]
        vals += [v for v in rev if len(v) >= 5 and v in line]
        cands = sorted({v for v in vals if v and v in line and not any(r.search(v) for r in keep_res)
                        and MS._norm(v) not in MS._STOP and len(MS._norm(v)) >= 2}, key=len, reverse=True)
        if cands:                                          # single pass -> reversible (see maskstream)
            pat = re.compile("|".join(re.escape(v) for v in cands))
            line = pat.sub(lambda m: MS._tok(m.group(0), mapping, rev), line)
        out.append(line)
    return "\n".join(out)


def _mask_json(obj, mapping, rev, keep_res):
    """DB-style JSON result: DEFAULT-DENY by field name. Masks each string value whose key is not a
    kept analysis field as a single whole-value token; recurses into objects/arrays; leaves numbers,
    booleans and kept fields untouched."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                out[k] = _mask_json(v, mapping, rev, keep_res)
            elif isinstance(v, str) and v.strip() and not _keep_field(_normk(k)) \
                    and not any(r.search(v) for r in keep_res):
                out[k] = MS._tok(v, mapping, rev)
            else:
                out[k] = v
        return out
    if isinstance(obj, list):
        return [_mask_json(v, mapping, rev, keep_res) for v in obj]
    return obj


def _mask_textblock(t, mapping, rev, keep_res, mask_res):
    """A tool-result text block is often JSON (DB rows) — mask by field; else mask as free text."""
    s = t.strip()
    if s and s[0] in "[{":
        try:
            return json.dumps(_mask_json(json.loads(t), mapping, rev, keep_res), ensure_ascii=False)
        except (ValueError, TypeError):
            pass
    return _mask_text(t, mapping, rev, mask_res, keep_res)


def _mask_result(result, mapping, rev, keep_res, mask_res):
    if not isinstance(result, dict):
        return result
    for key in ("content", "contents"):        # tools/call -> content[], resources/read -> contents[]
        arr = result.get(key)
        if isinstance(arr, list):
            for block in arr:
                if isinstance(block, dict) and isinstance(block.get("text"), str):
                    block["text"] = _mask_textblock(block["text"], mapping, rev, keep_res, mask_res)
    sc = result.get("structuredContent")
    if isinstance(sc, (dict, list)):
        result["structuredContent"] = _mask_json(sc, mapping, rev, keep_res)
    return result


def _pump(src, dst):
    for chunk in iter(lambda: src.readline(), b""):
        dst.write(chunk)
        dst.flush()


def main():
    args = sys.argv[1:]
    down = args[args.index("--") + 1:] if "--" in args else args
    if not down:
        sys.stderr.write("tokenwall-mcp: usage: tokenwall-mcp -- <downstream mcp command ...>\n")
        sys.exit(2)

    cfg = MS._load_config([])
    level = cfg.get("level", "standard")
    reversible = cfg.get("reversible", True)
    keep_res = MS._compile(cfg.get("keep", []))
    mask_res = MS._compile(cfg.get("mask", [])) + (MS._STRICT if level == "strict" else [])
    global _MASK_FIELDS, _KEEP_FIELDS            # per-field overrides from config
    _MASK_FIELDS = {_normk(k) for k in cfg.get("mask_fields", [])}
    _KEEP_FIELDS = {_normk(k) for k in cfg.get("keep_fields", [])}

    proc = subprocess.Popen(down, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=sys.stderr)

    def _pump_close(src, dst):                   # relay then signal EOF so the child can exit
        _pump(src, dst)
        try:
            dst.close()
        except OSError:
            pass

    if level == "off":                           # pure passthrough, no parsing
        threading.Thread(target=_pump_close, args=(sys.stdin.buffer, proc.stdin), daemon=True).start()
        _pump(proc.stdout, sys.stdout.buffer)
        proc.wait()
        return

    mp = os.path.expanduser("~/.tokenwall/stream-map.json")
    os.makedirs(os.path.dirname(mp), exist_ok=True)
    mapping = {}
    if os.path.exists(mp):
        try:
            mapping = {k: v for k, v in json.load(open(mp)).items()
                       if isinstance(k, str) and isinstance(v, str)}
        except (OSError, json.JSONDecodeError, AttributeError):
            mapping = {}
    rev = {v: k for k, v in mapping.items()}
    pending = {}                                  # json-rpc id -> method (tools/call | resources/read)
    lock = threading.Lock()

    def upstream():                               # agent -> downstream: note which ids are tool calls
        for raw in iter(sys.stdin.buffer.readline, b""):
            try:
                msg = json.loads(raw)
                if isinstance(msg, dict) and msg.get("method") in ("tools/call", "resources/read") \
                        and "id" in msg:
                    pending[str(msg["id"])] = msg["method"]
            except (ValueError, TypeError):
                pass
            proc.stdin.write(raw)
            proc.stdin.flush()
        try:
            proc.stdin.close()
        except OSError:
            pass

    threading.Thread(target=upstream, daemon=True).start()

    for raw in iter(proc.stdout.readline, b""):   # downstream -> agent: mask tool-call results
        out = raw
        try:
            msg = json.loads(raw)
            if isinstance(msg, dict) and "id" in msg and str(msg["id"]) in pending \
                    and isinstance(msg.get("result"), dict):
                pending.pop(str(msg["id"]), None)
                with lock:
                    msg["result"] = _mask_result(msg["result"], mapping, rev, keep_res, mask_res)
                    if reversible:
                        json.dump(mapping, open(mp, "w"))
                out = (json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8")
        except (ValueError, TypeError):
            out = raw
        sys.stdout.buffer.write(out)
        sys.stdout.buffer.flush()
    proc.wait()


if __name__ == "__main__":
    main()
