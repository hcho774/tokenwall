#!/usr/bin/env python3
"""A minimal stdio MCP server used only by test_mcp.py — returns PII-laden DB rows so we can prove
the proxy masks tool results while leaving the protocol (initialize / tools/list) untouched."""
import json
import sys

ROWS = [{
    "customerName": "Maria Hernandez", "email": "maria.h@gmail.com", "phone": "415-555-0137",
    "appointmentDate": "2026-11-24", "serviceName": "Deep Tissue", "status": "booked",
    "amount": 120, "customerId": "cus_8821", "therapistName": "John Pruitt",
}]

for raw in sys.stdin.buffer:
    try:
        msg = json.loads(raw)
    except ValueError:
        continue
    m, i = msg.get("method"), msg.get("id")
    if m == "initialize":
        r = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
             "serverInfo": {"name": "fake", "version": "1"}}
    elif m == "tools/list":
        r = {"tools": [{"name": "query", "description": "run sql",
                        "inputSchema": {"type": "object", "properties": {"sql": {"type": "string"}}}}]}
    elif m == "tools/call":
        r = {"content": [{"type": "text", "text": json.dumps(ROWS)}],
             "structuredContent": {"rows": ROWS}}
    elif m == "resources/read":
        r = {"contents": [{"uri": "file://notes.txt", "mimeType": "text/plain",
                           "text": "reminder: call Maria Hernandez at 415-555-0137 re booking"}]}
    else:
        r = {}
    if i is not None:
        sys.stdout.buffer.write((json.dumps({"jsonrpc": "2.0", "id": i, "result": r}) + "\n").encode())
        sys.stdout.buffer.flush()
