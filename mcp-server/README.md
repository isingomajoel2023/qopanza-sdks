# Qopanza MCP server

Lets an AI coding agent — Claude Code, Cursor, Windsurf, Claude Desktop —
scan an app for exposed secrets and open databases, and then fix what it
finds.

The point is that the person using it never sees this. They type:

> check my app is secure before I launch

and the agent calls `scan_app_url`, gets structured findings back, calls
`get_fixes`, and applies the edits. No dashboard, no report to read, no
signup flow in the middle of their work.

## Why this exists rather than a CLI

The audience is someone who built an app on Lovable, Bolt, v0 or Replit.
They do not have a terminal habit, and a scan *report* is homework — a
list of things to go and do, in vocabulary they do not have. An agent
with these tools skips the report entirely and changes the code.

That also fixes the hardest part of the product: explaining what row-level
security is. The agent does not need it explained. It needs a policy and a
file to put it in, which is what `get_fixes` returns.

## Install

Nothing to clone or build. Your agent runs it with `npx`, which fetches
the published package the first time. Node 18 or newer.

**Claude Code:**

```bash
claude mcp add qopanza -e QOPANZA_API_KEY=qsk_... -- npx -y qopanza-mcp
```

**Codex** (OpenAI):

```bash
codex mcp add qopanza --env QOPANZA_API_KEY=qsk_... -- npx -y qopanza-mcp
```

or by hand in `~/.codex/config.toml`:

```toml
[mcp_servers.qopanza]
command = "npx"
args = ["-y", "qopanza-mcp"]

[mcp_servers.qopanza.env]
QOPANZA_API_KEY = "qsk_..."
```

**Grok Build** (xAI) — in `~/.grok/config.toml`. Grok expands
`${QOPANZA_API_KEY}` from your shell at start-up, so the key never has to
be written into the file. `grok mcp doctor qopanza` checks the connection.

```toml
[mcp_servers.qopanza]
command = "npx"
args = ["-y", "qopanza-mcp"]
env = { QOPANZA_API_KEY = "${QOPANZA_API_KEY}" }
```

**Cursor** (`~/.cursor/mcp.json`), **Windsurf** (`~/.codeium/windsurf/mcp_config.json`)
and **Claude Desktop** (`claude_desktop_config.json`) all take the same
block:

```json
{
  "mcpServers": {
    "qopanza": {
      "command": "npx",
      "args": ["-y", "qopanza-mcp"],
      "env": {
        "QOPANZA_API_KEY": "qsk_..."
      }
    }
  }
}
```

Then ask your agent something like *"scan https://myapp.com for exposed
secrets and fix what you find"*.

`QOPANZA_API_KEY` comes from **API Keys** in the dashboard. With a free
account the scans return the score and every finding by name and
severity, locked; where each one is, the evidence, the explanation and
`get_fixes` need App Security, so an agent can only fix the site on App
Security or above. The key lives in
your agent's local config, never in your project's code. `QOPANZA_BASE_URL`
defaults to `https://api.qopanza.com/v1`; set it only for a self-hosted
deployment.

### Lovable, Replit and other cloud agents: the hosted server

Agents that run in the vendor's cloud cannot launch `npx`. They connect to
a server by URL instead, and Qopanza hosts one with the same four tools:

```
https://api.qopanza.com/mcp
```

Authenticate with your API key, either as `Authorization: Bearer qsk_...`
or as an `X-API-Key: qsk_...` header.

- **Lovable:** Connectors → **+** → **MCP server**. Server name `Qopanza`,
  the URL above, and choose **Bearer token or API key** with your key.
- **Replit:** Integrations → MCP Servers → **+ Add MCP server**. Display
  name `Qopanza`, the URL above as **MCP Server URL**, then **Advanced
  settings** → header `X-API-Key` with your key → **Test & save**.

### From source

For working on the server itself:

```bash
cd mcp-server
npm install
npm run build
claude mcp add qopanza -- node "$(pwd)/dist/index.js"
```

## Tools

| Tool | Plan | What it does |
|---|---|---|
| `scan_app_url` | Free (details: **App Security**) | Fetches a deployed site and reads the JavaScript it serves. Anything found is already public. Free accounts get each finding's name and severity; App Security adds where it is and why it matters. |
| `scan_app_code` | Free (details: **App Security**) | Scans one file's contents — what an agent calls while editing. Same split as `scan_app_url`. |
| `get_fixes` | **App Security** or above | Turns findings into exact edits, config files and SQL policies. |
| `scan_crypto` | Free | The quantum-vulnerability scan, for code with its own cryptography. |
| `list_pentest_projects` | **Pentest** | The account's pentest projects: whether ownership is verified, whether an authorization is signed (and until when), and the latest run. |
| `start_pentest` | **Pentest** | Starts an automated penetration test, only inside an authorization a person signed in the dashboard. It cannot sign, widen or revoke one, and needs a key created by an account admin. |
| `pentest_status` | **Pentest** | Live progress: the check running now, requests sent, findings so far. |
| `pentest_findings` | **Pentest** | The findings, most serious first, with evidence, the fix and a prompt for the agent to apply it. |
| `retest_finding` | **Pentest** | Re-runs the check behind one finding to confirm a fix worked. |

Each tool carries MCP annotations: the scans and the pentest read tools are
marked read-only, so clients such as Base44 can allow them without asking.
`start_pentest` and `retest_finding` send test traffic and are not.

Every tool needs `QOPANZA_API_KEY`. Without one the server does not fail
silently: the agent is told the key is missing and where to get it. (The
no-account scan on qopanza.com/scan is a separate, rate-limited endpoint
this server does not use.)

## The thing an agent must not get wrong

`get_fixes` returns steps with an `automatable` flag. **Key rotation is
never automatable** — it happens in someone else's console, and this
server has no access to it.

An agent that applies the code edits and reports "fixed" while the leaked
key is still live has made things worse: the user now believes they are
safe. The tool descriptions say this explicitly, and every response
repeats the count of manual steps outstanding, because the model reads
the response far more carefully than it reads the schema.
