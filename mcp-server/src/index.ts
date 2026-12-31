#!/usr/bin/env node
/**
 * Qopanza in an AI coding agent that runs on your computer: Claude Code, Codex,
 * Cursor, Windsurf, VS Code, Claude Desktop.
 *
 * It passes everything on to Qopanza's hosted MCP server, which lists the tools
 * and runs them. So a tool added there is here the same day, with nothing to
 * update, and it does the same thing whichever way you connected.
 *
 * It adds the one thing only a program on your computer can do: read the project
 * you have open and send its code for a security review (`review_project`).
 */

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import path from "node:path";
import { collectCode } from "./code.js";

const VERSION = "0.3.0";
const API = (process.env.QOPANZA_BASE_URL ?? "https://api.qopanza.com").replace(/\/+$/, "").replace(/\/v1$/, "");
const KEY = (process.env.QOPANZA_API_KEY ?? "").trim();
const TIMEOUT_MS = 150_000;

const NO_KEY =
  "Qopanza is not connected yet: it needs an API key. Tell the user to sign in at https://qopanza.com, open " +
  "API Keys, create one, and put it in this tool's settings as QOPANZA_API_KEY. Then restart the agent.";

type Json = Record<string, any>;

let nextId = 1;

/** One call to the hosted server. Throws an Error with a sentence a person can act on. */
async function hosted(method: string, params: Json = {}): Promise<Json> {
  let response: Response;
  try {
    response = await fetch(`${API}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "X-API-Key": KEY,
        "User-Agent": `qopanza-mcp/${VERSION}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: nextId++, method, params }),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new Error(`Could not reach Qopanza at ${API} (${reason}). Try again in a moment.`);
  }
  let body: Json = {};
  try {
    body = (await response.json()) as Json;
  } catch {
    // Not JSON: a proxy's error page.
  }
  if (body.error) throw new Error(body.error.message ?? "Qopanza refused the request.");
  if (!response.ok || !body.result) throw new Error(`Qopanza answered HTTP ${response.status}. Try again in a moment.`);
  return body.result as Json;
}

const REVIEW_PROJECT = {
  name: "review_project",
  description:
    "Have the user's AI Security Engineer review the project that is open on this computer: business logic, who can " +
    "reach whose data, sign-in, payments, AI features, secrets and cryptography. Use this, not review_code, " +
    "whenever the code is on this computer: it reads the files itself, so you do not have to send them. Use it when " +
    "the user asks for a security review, asks if their app is safe, or is about to ship. What git ignores and " +
    "files that hold secrets (.env, keys) are never sent. Returns a review_id and takes a few minutes: read it with " +
    "code_review_result, then make the changes and call mark_risk_fixed.",
  inputSchema: {
    type: "object",
    properties: {
      folder: {
        type: "string",
        description: "Full path of the project's folder, or of one part of it. Omit for the folder that is open.",
      },
      question: { type: "string", description: "What to look at in particular. Omit for everything." },
    },
  },
  annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
};

function text(message: string, isError = false): Json {
  return { content: [{ type: "text", text: message }], ...(isError ? { isError: true } : {}) };
}

async function reviewProject(args: Json): Promise<Json> {
  const folder = path.resolve(typeof args.folder === "string" && args.folder ? args.folder : process.cwd());
  if (folder === path.parse(folder).root || folder === process.env.HOME) {
    return text("Give the project's own folder, not the whole computer.", true);
  }
  let code;
  try {
    code = await collectCode(folder);
  } catch {
    return text(`Could not read ${folder}. Give the full path of the project's folder.`, true);
  }
  if (!code.files.length) return text(`There is no code to review in ${folder}.`, true);
  const result = await hosted("tools/call", {
    name: "review_code",
    arguments: { name: path.basename(folder), files: code.files, question: args.question ?? "" },
  });
  if (code.skipped && !result.isError && result.structuredContent) {
    result.content.push({
      type: "text",
      text:
        `The project is big: ${code.skipped} more code files were not sent. The ones that handle sign-in, money, ` +
        "data and admin work went first. To review the rest, call review_project again with one folder of it.",
    });
  }
  return result;
}

const server = new Server(
  { name: "qopanza", version: VERSION },
  {
    capabilities: { tools: {} },
    instructions:
      "Qopanza is the user's AI Security Engineer. When they ask whether what they built is secure, use " +
      "review_project on the open folder, and scan_app_url if it is published. Fix what is found in their code and " +
      "say plainly what only they can do. engineer_status says how their security is going and what to set up " +
      "next; ask_engineer gives the engineer any other job. Approvals happen in the dashboard, by a person: never " +
      "claim to have given one.",
  },
);

server.setRequestHandler(ListToolsRequestSchema, async () => {
  if (!KEY) return { tools: [REVIEW_PROJECT] };
  const { tools } = await hosted("tools/list");
  return { tools: [REVIEW_PROJECT, ...(tools as Json[])] } as any;
});

server.setRequestHandler(CallToolRequestSchema, async (request): Promise<any> => {
  if (!KEY) return text(NO_KEY, true);
  const args = (request.params.arguments ?? {}) as Json;
  try {
    if (request.params.name === "review_project") return await reviewProject(args);
    return await hosted("tools/call", { name: request.params.name, arguments: args });
  } catch (error) {
    return text(error instanceof Error ? error.message : String(error), true);
  }
});

await server.connect(new StdioServerTransport());
