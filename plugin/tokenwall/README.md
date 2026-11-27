# Tokenwall — PII masking for AI coding agents

When you develop *with* an AI agent, the agent reads your logs, terminal output, and dev-server
console — and real customer data flows straight to the AI platform. If you connect a production
backup locally and ask the agent to "watch the logs," every name, email, phone, and SSN leaks.

Tokenwall sits in between. When the agent starts a dev server, a Claude Code hook silently pipes the
output through a local masker, so the agent only ever sees deterministic tokens:

```
customer="Maria Hernandez" phone=415-555-0137 (142ms) 200 OK
        ↓
customer="⟦ENTITY-PII-3ab3a8c0⟧" phone=⟦ENTITY-PII-2819e45f⟧ (142ms) 200 OK
```

Same value → same token across the whole stream, so events still correlate and the agent can still
debug. The token→value map never leaves your machine — only you can unmask:

```
tail -f /tmp/your.log | tokenwall-maskstream --unmask
```

## Install

```
/plugin marketplace add hcho774/tokenwall
/plugin install tokenwall
```

That's it — no shell script, no PATH setup, no `settings.json` editing, no dependencies. The hook
is wired automatically and the masker is a single Python stdlib file (instant startup, nothing to
compile or download).

## Also: mask DB / browser MCP results

The hook covers terminal/log stdout. The other big leak is **MCP tool results** — when the agent
queries your database through a Postgres/Supabase MCP, or scrapes a page through a browser MCP, the
rows and page text flow straight to the AI. Tokenwall ships a transparent MCP proxy (`tokenwall-mcp`)
that wraps any stdio MCP server and masks its tool results on the way back. Prefix the server's
command in your `.mcp.json`:

```jsonc
// before
"postgres": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-postgres", "$DATABASE_URL"] }
// after — same server, now masked
"postgres": { "command": "tokenwall-mcp",
              "args": ["--", "npx", "-y", "@modelcontextprotocol/server-postgres", "$DATABASE_URL"] }
```

DB rows are masked by the same DEFAULT-DENY field policy as Tokenwall's data tool (keep
dates/amounts/counts/status and product/room/service names; mask names, emails, ids, free text) —
and with the **same tokens** as your logs, so `Maria Hernandez` is the same `⟦ENTITY-PII-3ab3a8c0⟧`
everywhere. (`tokenwall-mcp` is put on your PATH by `install.sh`; it's also bundled at
`${CLAUDE_PLUGIN_ROOT}/lib/tokenwall-mcp.py`.)

## Also: block secret files

A "don't read `.env`" instruction isn't enforced — the agent can still open it and leak your DB
password and API keys to the AI. Native `Read` output can't be masked (the hook can only see a tool
call *before* it runs, not rewrite its result), so for secret files Tokenwall **denies the read
outright** — on both the `Read` tool and Bash (`cat`/`grep`/`head`/`source` … `.env`). Covered by
default: `.env` / `.env.*` (but not `.env.example`), `*.pem` / `*.key` / keystores, `id_rsa` &
`~/.ssh/*`, `credentials` / `secrets.*`, `.npmrc` / `.netrc` / `.pgpass`, `~/.aws/credentials`.

Relax or extend it in `~/.tokenwall/config.json` (or a project `.tokenwall.json`):

```json
{ "block_files": ["\\.vault$"], "allow_files": ["\\.env\\.ci$"] }
```

## What it masks

- **Structured logs** (`customer="…"`, `phone=…`, emails, SSNs, cards, IPs) via field-aware
  detection + regex — reliable, no ML model.
- **Secrets** (API keys, JWTs, UUIDs, long hex) at `strict` level.
- Preserves everything the agent needs to work: status codes, timings, HTTP verbs, error types,
  request IDs, your `EDG-####` tags.

## Configure

Drop `.tokenwall.json` in your project root (or `~/.tokenwall/config.json`):

```json
{
  "level": "standard",
  "keep": ["EDG-\\d+"],
  "mask": [],
  "mask_fields": ["memo", "notes"],
  "keep_fields": ["employeeCode"],
  "reversible": true
}
```

- `level`: `off` | `standard` | `strict` (strict also scrubs secrets)
- `keep` / `mask`: regexes for **values** to never / always mask (your ticket IDs, etc.)
- `mask_fields` / `keep_fields`: **field names** to always mask / always keep, overriding the default
  policy — applies to DB/JSON (MCP proxy) and `key=value` logs. e.g. force-mask a free-text `notes`
  column, or keep an internal `employeeCode` that would otherwise be masked.
- `reversible`: keep the local unmask map

Prose-heavy masking (names in free text, not key=value) is available via an optional NER engine —
`tokenwall-maskstream --ner` — not installed by default to keep this zero-dependency.
