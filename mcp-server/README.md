# Qopanza in your AI coding tool

Your AI Security Engineer, inside Claude Code, Codex, Cursor, Lovable, Base44
and any other tool that speaks MCP. You say:

> Review this project's security with Qopanza and fix what it finds.

Your tool has the engineer review the code, explains what it found in plain
words, and makes the changes. No report to read.

## Connect

You need an API key made by an admin of your account, from **API Keys** in the
[dashboard](https://qopanza.com/go/keys). There, these steps come with your key
filled in. Node 18 or newer.

**Claude Code**

```bash
claude mcp add qopanza --scope user -e QOPANZA_API_KEY=qsk_... -- npx -y qopanza-mcp@latest
```

**Codex**

```bash
codex mcp add qopanza --env QOPANZA_API_KEY=qsk_... -- npx -y qopanza-mcp@latest
```

or in `~/.codex/config.toml`:

```toml
[mcp_servers.qopanza]
command = "npx"
args = ["-y", "qopanza-mcp@latest"]
env = { QOPANZA_API_KEY = "qsk_..." }
```

**Cursor** (`~/.cursor/mcp.json`), **Windsurf** (`~/.codeium/windsurf/mcp_config.json`)
and **Claude Desktop** (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "qopanza": {
      "command": "npx",
      "args": ["-y", "qopanza-mcp@latest"],
      "env": { "QOPANZA_API_KEY": "qsk_..." }
    }
  }
}
```

### Tools in the cloud: Lovable, Base44, Replit

They cannot run a program on your computer, so they connect to the same tools at
an address:

```
https://api.qopanza.com/mcp
```

Send your key as the header `X-API-Key`, or as a bearer token.

- **Lovable:** Connectors, **Add custom**, **MCP server**. The address, then
  **Bearer token or API key** with your key.
- **Base44** (Builder plan and above): profile icon, Settings, **MCP connections**,
  **Add custom MCP**. The address, and a custom header `X-API-Key` with your key.
  **Test & add**.
- **Replit:** Integrations, **MCP Servers**, **+ Add MCP server**. The address, then
  under Advanced settings the header `X-API-Key`. **Test & save**.

## What it can do

| Tool | Plan | What it does |
|---|---|---|
| `review_project` | Startup | Reviews the project open on this computer: business logic, access, data, sign-in, payments, AI features, cryptography. |
| `review_code`, `code_review_result` | Startup | The same for files the tool sends (cloud tools), and the result. |
| `engineer_status` | Free | How your security is going, and what to set up next. |
| `assign_engineer`, `assignment_status` | Startup | Puts it in charge of one app: find, fix, prove, report. And how far it is. |
| `ask_engineer`, `engineer_jobs` | Startup | Any other job, in your own words, and what came of it. |
| `security_risks`, `fix_risk`, `mark_risk_fixed` | Startup | Open risks; a pull request that fixes one; closing one you fixed. |
| `security_incidents`, `report_incident`, `security_report` | Startup | Attacks it is handling, and its report. |
| `scan_app_url`, `scan_app_code` | Free; details with Startup | Leaked keys and open databases in a live site or a file. |
| `get_fixes` | Startup | Exact edits for what a scan found. |
| `scan_crypto` | Free | Cryptography a quantum computer breaks. |
| `list_pentest_projects`, `start_pentest`, `pentest_status`, `pentest_findings`, `retest_finding` | Startup | A pentest you signed for in the dashboard: start it, follow it, fix, retest. |

`review_project` lives in this package. Every other tool is read from the hosted
server, so new ones appear without an update.

## What leaves your computer

For `review_project`: the source files of that folder. What git ignores,
libraries, builds, and files that hold secrets (`.env`, keys, credentials) stay.
Secrets written inside the code are hidden from the AI, and Qopanza deletes the
code when the review ends. A project too big to send whole sends what handles
sign-in, money, data and admin work first, and says what was left.

## What it cannot do for you

Approve what the engineer asks, sign a pentest, hire the engineer, accept a risk,
or replace a leaked key at the provider. Those need a person, and the answers say
where. No tool for them exists here, so an agent that was tricked by a web page
cannot do them either.

## Working on this package

```bash
npm install && npm run build
claude mcp add qopanza-dev -e QOPANZA_API_KEY=qsk_... -- node "$(pwd)/dist/index.js"
```

`QOPANZA_BASE_URL` points it at a backend you run yourself.
