#!/usr/bin/env python3
"""Tests for the zero-dependency log masker (airlock-maskstream). Pure stdlib — fast, no engine.
Run: python3 test_maskstream.py"""
import importlib.util
import os

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("maskstream", os.path.join(HERE, "airlock-maskstream.py"))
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


def kv(s):
    return [(mo.group(1) or mo.group(2) or mo.group(3)) for mo in m._KV.finditer(s)]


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

# tokens identical to the rest of Airlock (sha256('ENTITY_PII|'+value)[:8]) + consistent
mapping, rev = {}, {}
check("golden Maria", m._tok("Maria Hernandez", mapping, rev) == "⟦ENTITY-PII-3ab3a8c0⟧")
check("golden email", m._tok("m@x.com", {}, {}) == "⟦ENTITY-PII-1909b7b7⟧")
check("consistent same value", m._tok("Maria Hernandez", mapping, rev) == "⟦ENTITY-PII-3ab3a8c0⟧")
check("distinct values distinct tokens", m._tok("John Pruitt", mapping, rev) != "⟦ENTITY-PII-3ab3a8c0⟧")

# log stopwords never masked
check("'ok' is a stopword", m._norm("OK") in m._STOP)
check("'prisma' is a stopword", m._norm("Prisma") in m._STOP)
check("a name is not a stopword", m._norm("Maria") not in m._STOP)

print(f"\n{_p} passed, {_f} failed")
raise SystemExit(1 if _f else 0)
