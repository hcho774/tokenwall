#!/usr/bin/env python3
"""tokenwall-maskstream — stream PII masking for logs / command output (Tokenwall for coding agents).

Pipe a backend's stdout through it so the log file — and anything that reads it (your background
grep loop, the AI agent) — only ever sees ⟦tokens⟧, never real names/emails/phones. Same value ->
same token across the stream, so events still correlate. The token->value map stays local so only
you can unmask.

  yarn start 2>&1 | tokenwall-maskstream > /tmp/api.log     # mask at the source
  cat masked.txt | tokenwall-maskstream --unmask            # restore real values (local only)
  tokenwall-maskstream --scrub /tmp/old.log                 # retroactively mask an existing file/dir

ZERO dependencies by default: pure Python stdlib (regex + key=value field detection + SHA-256
tokens) — instant startup, nothing to install, so it runs fine inside a per-command hook. Logs are
structured (customer="Maria Hernandez", phone=..., emails, secrets), so regex + field detection
catch the PII without a heavy NER model. For prose-heavy masking add --ner (uses the Presidio engine
if installed). Tokens are identical to the rest of Tokenwall (sha256("ENTITY_PII|"+value)[:8]).

Options:
  --unmask           swap ⟦tokens⟧ back to real values using the saved map
  --map PATH         map file (default ~/.tokenwall/stream-map.json)
  --level L          off | standard | strict   (overrides config; strict also scrubs secrets)
  --config PATH      .tokenwall.json (else discovered from cwd up, then ~/.tokenwall/config.json)
  --ner              also run the Presidio NER engine for names in free prose (optional, slower)
  --scrub PATH       retroactively mask a file or directory; writes <file>.masked (--in-place to overwrite)
"""
import hashlib
import json
import os
import re
import sys

# ---- built-in PII detectors (no external deps) ----
_PII = [
    re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"),                                           # email
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),                                              # US SSN
    re.compile(r"\b(?:\d[ -]){12,15}\d\b"),                                            # spaced card
    re.compile(r"(?:\+?1[-.\s]?)?(?:\(\d{3}\)[-.\s]?|\d{3}[-.\s])\d{3}[-.\s]\d{4}"),   # phone
    re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"),                                        # IPv4
]
# `strict` also scrubs secrets/tokens
_STRICT = [
    re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),  # uuid
    re.compile(r"\b[A-Za-z0-9_-]{18,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),                   # JWT
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),                                                             # AWS key
    re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9]{16,}\b"),                                                # api key
    re.compile(r"\b[0-9a-fA-F]{32,}\b"),                                                             # long hex
]
# field-aware for logs: identity key=value / key="value" -> mask the whole VALUE (reliable, consistent)
_ID_KEY = (r"customer\w*|client\w*|guest\w*|patient\w*|member\w*|username|user|therapist\w*|staff|"
           r"employee|fullname|first_?name|last_?name|name|contact\w*|recipient\w*|sender\w*|email|"
           r"e-?mail|phone\w*|mobile|tel|cell|ssn|dob|dateofbirth|address\w*|holder\w*")
def _build_kv(extra_keys=()):
    """field-aware key=value matcher. group(1)=key, group(2|3|4)=value. extra_keys adds the user's
    mask_fields so their values are masked too."""
    keys = _ID_KEY + "".join("|" + re.escape(k) for k in extra_keys)
    return re.compile(r'(?i)\b(' + keys + r')\s*[:=]\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s",;}\])]+))')


_KV = _build_kv()
_MASK_FIELDS, _KEEP_FIELDS = set(), set()        # per-user field overrides, set from config in main()
# tech/log terms that must never be masked — the agent needs them to monitor
_STOP = {
    "ok", "created", "accepted", "nocontent", "notfound", "badrequest", "unauthorized", "forbidden",
    "conflict", "error", "warn", "warning", "info", "debug", "trace", "fatal", "true", "false",
    "null", "undefined", "none", "nan", "get", "post", "put", "patch", "delete", "head", "options",
    "prisma", "typeerror", "referenceerror", "rangeerror", "syntaxerror", "exception", "pm", "am",
    "utc", "gmt", "ssn", "dob", "phone", "email", "name", "address", "localhost",
}


def _norm(s):
    return "".join(c for c in s.lower() if c.isalnum())


def _tok(val, mapping, rev):
    """Content-keyed token, identical scheme to the rest of Tokenwall; guaranteed unique."""
    if val in rev:
        return rev[val]
    i = 0
    while True:
        salt = f"#{i}" if i else ""
        h = hashlib.sha256(("ENTITY_PII|" + val + salt).encode()).hexdigest()[:8]
        ph = f"⟦ENTITY-PII-{h}⟧"
        if ph not in mapping or mapping[ph] == val:
            mapping[ph] = val
            rev[val] = ph
            return ph
        i += 1


def _load_config(args):
    paths = []
    if "--config" in args:
        paths.append(args[args.index("--config") + 1])
    if os.environ.get("TOKENWALL_CONFIG"):
        paths.append(os.environ["TOKENWALL_CONFIG"])
    d = os.getcwd()
    for _ in range(5):
        paths.append(os.path.join(d, ".tokenwall.json"))
        d = os.path.dirname(d)
    paths.append(os.path.expanduser("~/.tokenwall/config.json"))
    for p in paths:
        try:
            if p and os.path.exists(p):
                return json.load(open(p))
        except (OSError, json.JSONDecodeError):
            continue
    return {}


def _compile(pats):
    out = []
    for p in pats:
        try:
            out.append(re.compile(p))
        except re.error as e:
            sys.stderr.write(f"[tokenwall] ignoring bad regex {p!r}: {e}\n")
    return out


def _lines():
    """readline() (not `for line in stdin`) so the masked log streams in real time."""
    while True:
        line = sys.stdin.readline()
        if not line:
            return
        yield line


def _map_path(args):
    if "--map" in args:
        return args[args.index("--map") + 1]
    return os.path.expanduser("~/.tokenwall/stream-map.json")


def _ner_spans(text, _cache={}):
    """Optional: Presidio names for free prose. Imported lazily only with --ner; absent -> [] ."""
    if "f" not in _cache:
        try:
            here = os.path.dirname(os.path.realpath(__file__))
            sys.path.insert(0, here)
            sys.path.insert(0, os.path.normpath(os.path.join(here, "..", "spike")))
            import mask_service as MS
            _cache["f"] = lambda t: [s.text for s in MS.D.prefilter(
                t, MS.ORG_CONFIG, MS.CFG, entities=["PERSON"], include_org=False)]
        except Exception:
            _cache["f"] = lambda t: []
    return _cache["f"](text)


def _mask_line(text, mapping, rev, mask_res, keep_res, use_ner=False):
    """Mask one line: field-aware key=value + built-in PII + custom/strict patterns + re-applied
    learned values, in a single left-to-right pass (longest alternative first) so a value can't match
    INSIDE a token we just inserted — which keeps masking fully reversible even with overlapping
    values. Shared by the stream loop and --scrub."""
    vals = []
    for m in _KV.finditer(text):                       # field-aware (reliable for logs)
        if _norm(m.group(1) or "") in _KEEP_FIELDS:    # user: always keep this field's value
            continue
        v = m.group(2) or m.group(3) or m.group(4)
        if v:
            vals.append(v.strip())
    for r in mask_res:                                 # custom + strict (secrets)
        vals += [m.group(0) for m in r.finditer(text)]
    for r in _PII:                                     # built-in PII patterns
        vals += [m.group(0) for m in r.finditer(text)]
    if use_ner:                                        # optional names-in-prose
        vals += _ner_spans(text)
    vals += [v for v in rev if len(v) >= 5 and v in text]   # re-apply learned values -> consistency
    cands = sorted({v for v in vals if v and v in text and not any(r.search(v) for r in keep_res)
                    and _norm(v) not in _STOP and len(_norm(v)) >= 2}, key=len, reverse=True)
    if cands:
        pat = re.compile("|".join(re.escape(v) for v in cands))
        text = pat.sub(lambda m: _tok(m.group(0), mapping, rev), text)
    return text


def _scrub(path, mapping, rev, mask_res, keep_res, use_ner, in_place, mp, reversible):
    """Retroactively mask an existing file or a directory of files (logs written before Tokenwall, or
    by a non-hook launch). Writes <file>.masked next to each (or overwrites with --in-place); skips
    binary/undecodable files; same tokens + shared map as the stream, so results are consistent and
    reversible (tokenwall-maskstream --unmask)."""
    targets = []
    if os.path.isdir(path):
        for root, _dirs, files in os.walk(path):
            targets += [os.path.join(root, fn) for fn in files if not fn.endswith(".masked")]
    else:
        targets = [path]
    files_done, before_total = 0, len(rev)
    for fp in targets:
        try:
            raw = open(fp, "rb").read()
        except OSError:
            continue
        if b"\x00" in raw[:8192]:                       # binary -> skip
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        before = len(rev)
        masked = "\n".join(_mask_line(ln, mapping, rev, mask_res, keep_res, use_ner)
                           for ln in text.split("\n"))
        if masked == text:
            continue                                    # nothing to mask
        out = fp if in_place else fp + ".masked"
        try:
            open(out, "w").write(masked)
        except OSError as e:
            sys.stderr.write(f"[tokenwall] cannot write {out}: {e}\n")
            continue
        files_done += 1
        sys.stderr.write(f"[tokenwall] scrubbed {fp} -> {out} (+{len(rev) - before} new values)\n")
    if reversible:
        json.dump(mapping, open(mp, "w"))
    sys.stderr.write(f"[tokenwall] scrub done: {files_done} file(s), {len(rev) - before_total} unique "
                     f"values masked (map: {mp}).\n")


def main():
    args = sys.argv[1:]
    mp = _map_path(args)
    os.makedirs(os.path.dirname(mp) or ".", exist_ok=True)
    mapping = {}
    if os.path.exists(mp):
        try:
            mapping = {k: v for k, v in json.load(open(mp)).items()
                       if isinstance(k, str) and isinstance(v, str)}
        except (OSError, json.JSONDecodeError, AttributeError):
            mapping = {}

    if "--unmask" in args:
        for line in _lines():
            for ph, orig in mapping.items():
                if ph in line:
                    line = line.replace(ph, orig)
            sys.stdout.write(line)
            sys.stdout.flush()
        return

    cfg = _load_config(args)
    level = args[args.index("--level") + 1] if "--level" in args else cfg.get("level", "standard")
    reversible = cfg.get("reversible", True)
    use_ner = "--ner" in args
    keep_res = _compile(cfg.get("keep", []))
    mask_res = _compile(cfg.get("mask", [])) + (_STRICT if level == "strict" else [])
    global _KV, _MASK_FIELDS, _KEEP_FIELDS           # per-field overrides from config
    _MASK_FIELDS = {_norm(k) for k in cfg.get("mask_fields", [])}
    _KEEP_FIELDS = {_norm(k) for k in cfg.get("keep_fields", [])}
    _KV = _build_kv(cfg.get("mask_fields", []))

    if level == "off":
        for line in _lines():
            sys.stdout.write(line)
            sys.stdout.flush()
        return

    rev = {v: k for k, v in mapping.items()}

    if "--scrub" in args:                                  # retroactively mask a file / directory
        i = args.index("--scrub")
        path = args[i + 1] if i + 1 < len(args) and not args[i + 1].startswith("-") else "."
        _scrub(path, mapping, rev, mask_res, keep_res, use_ner, "--in-place" in args, mp, reversible)
        return

    n = 0
    try:
        for line in _lines():
            had_nl = line.endswith("\n")
            text = _mask_line(line[:-1] if had_nl else line, mapping, rev, mask_res, keep_res, use_ner)
            sys.stdout.write(text + ("\n" if had_nl else ""))
            sys.stdout.flush()
            n += 1
            if reversible and n % 25 == 0:
                json.dump(mapping, open(mp, "w"))
    finally:
        if reversible:
            json.dump(mapping, open(mp, "w"))


if __name__ == "__main__":
    main()
