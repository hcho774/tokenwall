#!/usr/bin/env python3
"""Tests for the zero-dependency log masker (tokenwall-maskstream). Pure stdlib — fast, no engine.
Run: python3 test_maskstream.py"""
import importlib.util
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("maskstream", os.path.join(HERE, "tokenwall-maskstream.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

_p = _f = 0


def check(name, cond, detail=""):
    global _p, _f
    if cond:
        _p += 1
    else:
        _f += 1
        print(f"  ✗ {name}" + (f"  — {detail}" if detail else ""))


def kv(s):   # group(1)=key, group(2|3|4)=value
    return [(mo.group(2) or mo.group(3) or mo.group(4)) for mo in m._KV.finditer(s)]


# field-aware key=value (reliable for logs; no first-name split)
check("customer quoted", "Maria Hernandez" in kv('customer="Maria Hernandez"'))
check("therapist whole (no 'John' leak)", kv('therapist="John Pruitt"') == ["John Pruitt"])
check("phone unquoted", "415-555-0137" in kv("phone=415-555-0137"))
check("contact1Email", "maria.h@gmail.com" in kv("contact1Email=maria.h@gmail.com"))
check("non-identity key ignored", kv("appt=4821") == [])
check("status not identity", kv("status=rescheduled") == [])

# built-in PII regex
hit = lambda s: any(r.search(s) for r in m._PII)
check("email detected", hit("a.b@x.com"))
check("phone detected", hit("415-555-0137"))
check("ssn detected", hit("402-19-8831"))
check("prose not PII", not hit("just some words here"))

# tokens identical to the rest of Tokenwall (sha256('ENTITY_PII|'+value)[:8]) + consistent
mapping, rev = {}, {}
check("golden Maria", m._tok("Maria Hernandez", mapping, rev) == "⟦ENTITY-PII-3ab3a8c0⟧")
check("golden email", m._tok("m@x.com", {}, {}) == "⟦ENTITY-PII-1909b7b7⟧")
check("consistent same value", m._tok("Maria Hernandez", mapping, rev) == "⟦ENTITY-PII-3ab3a8c0⟧")
check("distinct values distinct tokens", m._tok("John Pruitt", mapping, rev) != "⟦ENTITY-PII-3ab3a8c0⟧")

# log stopwords never masked
check("'ok' is a stopword", m._norm("OK") in m._STOP)
check("'prisma' is a stopword", m._norm("Prisma") in m._STOP)
check("a name is not a stopword", m._norm("Maria") not in m._STOP)

# reversibility: mask -> unmask must reproduce the original even with overlapping values
# (a value that is a substring of another, repeated identifiers) — single-pass sub guarantees it
for line in ['user Maria, Maria Hernandez <maria@maria.com> id=Maria Hernandez role=admin',
             'a@b.com a@b.com.uk 415-555-0137 415-555-01370 customer="Jo" Jon Jones']:
    mp, rv = {}, {}
    masked = m._mask_line(line, mp, rv, [], [])
    un = masked
    for ph, orig in mp.items():
        un = un.replace(ph, orig)
    check(f"mask->unmask lossless: {line[:24]!r}", un == line, f"got {un!r}")
    check(f"no raw email left: {line[:24]!r}", "@" not in masked or "⟦" in masked)

# --scrub retroactively masks a file (and is reversible)
d = tempfile.mkdtemp()
f = os.path.join(d, "old.log")
open(f, "w").write('customer="Maria Hernandez" email=maria.h@gmail.com (142ms) 200 OK\n')
subprocess.run([sys.executable, os.path.join(HERE, "tokenwall-maskstream.py"),
                "--scrub", f, "--map", os.path.join(d, "m.json")],
               capture_output=True, timeout=20)
scrubbed = open(f + ".masked").read()
check("scrub removed the name", "Maria Hernandez" not in scrubbed)
check("scrub tokenized", "⟦ENTITY-PII-" in scrubbed)
check("scrub kept status/timing", "200 OK" in scrubbed and "142ms" in scrubbed)
un = subprocess.run([sys.executable, os.path.join(HERE, "tokenwall-maskstream.py"),
                     "--unmask", "--map", os.path.join(d, "m.json")],
                    input=scrubbed.encode(), capture_output=True, timeout=20).stdout.decode()
check("scrub is reversible", "Maria Hernandez" in un and "maria.h@gmail.com" in un)

# per-field config: keep_fields force-keeps, mask_fields force-masks (and adds non-identity keys)
m._KEEP_FIELDS, m._MASK_FIELDS = {"username"}, {"memo"}
m._KV = m._build_kv(["memo"])
out = m._mask_line('username=admin memo="call Bob" customer="Jane Doe"', {}, {}, [], [])
check("keep_fields keeps 'username' value", "admin" in out, out)
check("mask_fields masks 'memo' value", "call Bob" not in out and "⟦" in out, out)
check("default policy still masks customer", "Jane Doe" not in out, out)
m._KEEP_FIELDS, m._MASK_FIELDS, m._KV = set(), set(), m._build_kv()   # reset for isolation

print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
