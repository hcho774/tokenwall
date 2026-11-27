# Tokenwall — local PII masking for AI coding agents

When you develop *with* an AI coding agent, your real data leaks to the AI platform without you
typing a thing: the agent tails your dev-server logs, queries your database through an MCP, reads
your files. Customer names, emails, phone numbers, and the contents of `.env` all flow to the cloud.

**Tokenwall masks that data locally, before it reaches the AI** — the agent sees stable tokens like
`⟦ENTITY-PII-3ab3a8c0⟧`, while you still read the real values on your own machine. It runs as a
Claude Code plugin (or a one-line installer for any agent). **Zero dependencies, zero telemetry,
nothing leaves your machine** — it's a few stdlib-Python files you can read end to end.

```
log:  customer="Maria Hernandez" phone=415-555-0137 (142ms) 200 OK
                     │  Tokenwall (local)
AI sees: customer="⟦ENTITY-PII-3ab3a8c0⟧" phone=⟦ENTITY-PII-2819e45f⟧ (142ms) 200 OK
```

## Three leak channels, one plugin

| Channel | What leaks | How Tokenwall covers it |
|---|---|---|
| **① Terminal / logs** | dev-server stdout the agent monitors | a hook pipes the output through the masker |
| **② MCP tool results** | DB rows, scraped pages from a Postgres/browser MCP | `tokenwall-mcp`, a transparent masking proxy you put in front of any MCP server |
| **③ Secret files** | `.env`, keys, credentials read via `Read`/`cat` | the hook **blocks** the read outright (output can't be masked after the fact) |

Everything uses the **same content-keyed tokens**, so `Maria Hernandez` is the same token in a log
line and in a DB row — events still correlate. The token→value map stays local for unmasking.

## Install

**Claude Code (recommended):**
```
/plugin marketplace add hcho774/tokenwall
/plugin install tokenwall
```
Open a new session and develop as usual — the hook and secret-block activate automatically.

**Any agent / Cursor / plain shell:**
```
git clone https://github.com/hcho774/tokenwall && cd tokenwall && ./install.sh
```
Puts `tokenwall-maskstream` and `tokenwall-mcp` on your PATH and wires the Claude Code hook. Seconds, no
build, no venv. `./install.sh --uninstall` to remove.

## Use

Masking the terminal/log channel is automatic once installed. The other pieces:

```bash
# see real values locally (the map is private to your machine)
tail -f /tmp/api.log | tokenwall-maskstream --unmask

# mask a DB/browser MCP: prefix its command in .mcp.json with `tokenwall-mcp --`
# "db": { "command": "tokenwall-mcp",
#         "args": ["--","npx","-y","@modelcontextprotocol/server-postgres","$DATABASE_URL"] }
```

Config (`~/.tokenwall/config.json` or a project `.tokenwall.json`):
```json
{ "level": "standard", "keep": ["EDG-\\d+"], "mask_fields": ["notes"], "keep_fields": ["employeeCode"], "block_files": [], "allow_files": [], "reversible": true }
```
`level`: `off` | `standard` | `strict` (strict also scrubs secrets/UUIDs/JWTs in logs). `mask_fields`/`keep_fields` override the default policy per field name (always mask / always keep).

## How masking decides

- **Logs / free text** — regex (emails, phones, SSNs, cards, IPs) + field-aware `key="value"`
  detection + secret patterns. Structured logs don't need a heavy NER model, so the default path is
  pure stdlib and starts instantly. Prose-heavy masking can opt into a local NER engine (`--ner`).
- **DB-style JSON** — DEFAULT-DENY by field name: keep analysis dimensions (dates, amounts, counts,
  status, product/room/service names), mask everything else (names, emails, ids, free text). Rules
  live in [`core/mask-rules.json`](core/mask-rules.json).
- **Tokens** — `⟦ENTITY-PII-<8 hex>⟧` where the hex is `sha256("ENTITY_PII|" + value)`, so the same
  value always maps to the same token, and distinct values never collide.

## Why you can trust it

It's local and auditable by design — grep the source and you'll find **no network calls**
(`socket`/`urllib`/`requests`/`http` appear nowhere), no telemetry, and no credentials. The whole
masker is a handful of standard-library Python files. For a privacy tool, that's the point.

## Develop

```bash
python3 app/test_maskstream.py   # log masker
python3 app/test_mcp.py          # MCP proxy (drives a real JSON-RPC exchange)
python3 app/test_hook.py         # hook: secret-file block + dev-server rewrite
bash   plugin/sync.sh            # re-sync the bundled plugin copies after editing app/ or core/
```

## What this does *not* do

Tokenwall masks **data** (PII, secrets). It does **not** hide your **source code** from the AI — the
agent must read real code to edit it, and that code goes to the AI platform as normal. If keeping
source off the cloud is your goal, that needs a local model or a zero-retention agreement, not this.

## License

[AGPL-3.0-or-later](LICENSE). Open core: the masking engine, hook, and MCP proxy are free and
auditable. Commercial compliance/enterprise add-ons are separate.
