#!/usr/bin/env node
/**
 * MCP server for the Qopanza API.
 *
 * The product thesis in one file: the person who needs this most is not
 * going to read a security report. They are going to ask their coding
 * agent "is my app safe to launch", and the agent needs tools that
 * return something it can act on rather than prose it has to interpret.
 *
 * So every tool here returns two things — a human-readable block the
 * agent can relay, and a structured block it can work from. The
 * descriptions are written for a model deciding whether to call a tool,
 * which is a different audience from a developer reading docs, and they
 * matter more than they look: a tool the model never picks is a tool
 * that does not exist.
 */

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";

const BASE_URL = (
  process.env.QOPANZA_BASE_URL ?? "https://api.qopanza.com/v1"
).replace(/\/$/, "");
const API_KEY = process.env.QOPANZA_API_KEY ?? "";

interface Finding {
  kind: string;
  severity: string;
  confidence: string;
  title: string;
  location: string;
  line_number: number;
  evidence: string;
  explanation: string;
  remediation: string;
  /** Below App Security: only the title and severity are sent. */
  locked?: boolean;
  fixable: boolean;
  /**
   * The database table a finding is about, when it is about one. The
   * agent passes findings back to `get_fixes` verbatim, and this is what
   * lets the generated row-level-security policy name the right table —
   * without it the server has only `location`, which is a file path.
   */
  table?: string | null;
}

interface ScanResponse {
  target: string;
  reachable: boolean;
  error?: string | null;
  files_scanned: string[];
  findings: Finding[];
  critical_count: number;
  high_count: number;
  score: number;
  summary: string;
  fix_available: boolean;
  fix_hint: string;
}

class ApiError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

async function call<T>(path: string, body?: unknown, method: "GET" | "POST" = "POST"): Promise<T> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (API_KEY) headers["X-API-Key"] = API_KEY;

  const response = await fetch(`${BASE_URL}${path}`, {
    method,
    headers,
    body: method === "GET" ? undefined : JSON.stringify(body ?? {}),
  });

  if (!response.ok) {
    let detail = response.statusText;
    try {
      const parsed = (await response.json()) as { detail?: unknown };
      if (typeof parsed.detail === "string") detail = parsed.detail;
    } catch {
      // Non-JSON error body; statusText is the best available.
    }
    throw new ApiError(response.status, detail);
  }
  return (await response.json()) as T;
}

const SEVERITY_ORDER = ["critical", "high", "medium", "low"];

/**
 * Render findings for the model to read aloud.
 *
 * Deliberately leads with the count and the worst item. A model
 * summarising a long list tends to describe the first thing it read, so
 * the first thing it reads should be the thing that matters.
 */
function renderScan(scan: ScanResponse): string {
  if (!scan.reachable) {
    return `Could not reach ${scan.target}.\n${scan.error ?? ""}`.trim();
  }

  const lines: string[] = [
    `Scanned ${scan.target} — security score ${scan.score}/100`,
    scan.summary,
    "",
    `Files checked: ${scan.files_scanned.length}`,
    "",
  ];

  if (scan.findings.length === 0) {
    lines.push("No problems found.");
    return lines.join("\n");
  }

  const sorted = [...scan.findings].sort(
    (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity),
  );

  for (const finding of sorted) {
    const where =
      finding.line_number > 0
        ? `${finding.location}:${finding.line_number}`
        : finding.location;
    const hedge = finding.confidence === "likely" ? " (needs confirming)" : "";
    lines.push(`[${finding.severity.toUpperCase()}]${hedge} ${finding.title}`);
    if (finding.locked) {
      // Below App Security only the name and severity are sent; there is
      // no location or explanation to print, and fix_hint says why.
      lines.push("  details: locked (App Security)");
      lines.push("");
      continue;
    }
    lines.push(`  where: ${where}`);
    lines.push(`  what:  ${finding.explanation}`);
    // Empty below App Security: the fix is withheld, and fix_hint below
    // says where it comes from.
    if (finding.remediation) lines.push(`  fix:   ${finding.remediation}`);
    lines.push("");
  }

  lines.push(scan.fix_hint);
  return lines.join("\n");
}

function indented(text: string): string {
  return text
    .replace(/\n+$/, "")
    .split("\n")
    .map((line) => `       ${line}`)
    .join("\n");
}

const DASHBOARD = "https://qopanza.com";

// The pentest tools act only inside an authorization a person signed in the
// dashboard. Nothing here can sign, widen or revoke one: the API refuses
// that to API keys, so an agent can run what was approved and no more.
const PENTEST_TOOLS = new Set([
  "list_pentest_projects",
  "start_pentest",
  "pentest_status",
  "pentest_findings",
  "retest_finding",
]);

function pentestId(args: Record<string, unknown>, key: string): string {
  const value = String(args[key] ?? "").trim();
  if (!value || value.includes("/") || value.length > 80) {
    throw new ApiError(422, `Give a valid ${key}.`);
  }
  return encodeURIComponent(value);
}

type Json = Record<string, any>;

function projectLine(p: Json): string {
  const auth = p.authorization ?? {};
  let ready: string;
  if (!p.verified) ready = "ownership not verified yet (verify it in the dashboard first)";
  else if (!p.authorization || auth.revoked)
    ready = "verified; no signed authorization (sign one in the dashboard: New assessment)";
  else ready = `verified; authorization signed, valid until ${auth.window_end}`;
  const run = p.active_run ?? p.last_run;
  let last = "";
  if (run) {
    const label = p.active_run ? "running now" : "last run";
    last = `; ${label}: ${run.id} (${run.status}, ${run.findings} findings)`;
  }
  return `- ${p.label} — ${p.primary_host} (${p.target_kind}) — project_id ${p.id} — ${ready}${last}`;
}

function renderRun(run: Json): string {
  const lines = [`Run ${run.id}: ${run.status}${run.stop_reason ? ` (${run.stop_reason})` : ""}`];
  lines.push(
    `Requests sent: ${run.requests_made ?? 0} · findings: ${run.findings ?? 0} ` +
      `(critical ${run.critical ?? 0}, high ${run.high ?? 0}, medium ${run.medium ?? 0}, low ${run.low ?? 0})`,
  );
  const checks: Json[] = run.progress?.checks ?? [];
  if (checks.length) {
    lines.push("Checks:");
    for (const c of checks) {
      const note =
        c.state === "done" ? `${c.findings ?? 0} found` : c.state === "running" ? "testing now" : c.state;
      lines.push(`  - ${c.label}: ${note}`);
    }
  }
  const found: Json[] = run.live_findings ?? [];
  if (found.length) {
    lines.push("Found so far:");
    for (const f of found.slice(0, 10)) lines.push(`  - [${f.severity}] ${f.title}`);
  }
  if (run.status === "running" || run.status === "queued") {
    lines.push("Still running: check again with pentest_status in about 20-30 seconds.");
  } else if (run.status === "completed") {
    lines.push("Finished: call pentest_findings for the details and fixes.");
  }
  lines.push(`Watch it live in the dashboard: ${DASHBOARD} (Pentest).`);
  return lines.join("\n");
}

function renderPentestFindings(findings: Json[]): string {
  if (!findings.length) return "No findings in this run.";
  const out = [`${findings.length} finding(s), most serious first:`];
  for (const f of findings) {
    const fix = f.fix ?? {};
    out.push(`\n[${String(f.severity).toUpperCase()}] ${f.title}  (finding_id ${f.id}, ${f.status})`);
    out.push(`Where: ${f.location || "-"}`);
    if (f.why) out.push(`Why it matters: ${f.why}`);
    if (f.evidence) out.push(`Evidence: ${String(f.evidence).slice(0, 400)}`);
    if (fix.summary) out.push(`Fix: ${fix.summary}`);
    (fix.steps ?? []).forEach((step: Json, i: number) => {
      let text = step.title ?? "";
      if (step.detail) text = text ? `${text}: ${step.detail}` : step.detail;
      out.push(`  ${i + 1}. ${text}${step.filename ? ` (file: ${step.filename})` : ""}`);
      if (step.code) out.push(indented(step.code));
    });
    if (fix.ai_prompt) out.push("Prompt for an AI coding agent:\n" + indented(fix.ai_prompt));
  }
  return out.join("\n");
}

const PENTEST_TOOL_DEFS = [
  {
    name: "list_pentest_projects",
    description:
      "List the user's Qopanza pentest projects: each target's host, whether the user has proved " +
      "they own it, whether a signed authorization is in force (and until when), and the latest " +
      "assessment. Call this first when the user asks to pentest, security-test or attack-test " +
      "their app, to get the project_id for start_pentest.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "start_pentest",
    description:
      "Start an automated penetration test of one of the user's projects, under the authorization " +
      "they already signed in the Qopanza dashboard (scope, checks, time window, rate limit). It " +
      "sends real test traffic to their app, so only call it when the user asks for a pentest. If " +
      "the project is not verified or has no signed authorization in force, this explains what the " +
      "user must do in the dashboard; it cannot do that for them. Returns a run_id: follow it with " +
      "pentest_status, then pentest_findings.",
    inputSchema: {
      type: "object",
      properties: { project_id: { type: "string", description: "From list_pentest_projects." } },
      required: ["project_id"],
    },
  },
  {
    name: "pentest_status",
    description:
      "Live progress of a pentest run: which check is running, which are done and what each found, " +
      "requests sent, and findings so far. Call it every 20-30 seconds while the status is running " +
      "or queued, and tell the user what is happening.",
    inputSchema: {
      type: "object",
      properties: { run_id: { type: "string", description: "From start_pentest or list_pentest_projects." } },
      required: ["run_id"],
    },
  },
  {
    name: "pentest_findings",
    description:
      "The findings of a pentest run, most serious first: what is wrong, where, the evidence, why it " +
      "matters, and the fix, including a ready-to-use prompt for an AI coding agent. Use this to " +
      "explain the results and to apply the fixes to the user's code. After a fix is live, call " +
      "retest_finding to confirm it.",
    inputSchema: {
      type: "object",
      properties: { run_id: { type: "string" } },
      required: ["run_id"],
    },
  },
  {
    name: "retest_finding",
    description:
      "Re-run just the check behind one finding, to confirm a fix worked (it sends test traffic " +
      "again, within the same signed authorization). Use after the fix is deployed. Returns a new " +
      "run_id; when it completes, the finding is marked fixed or still open.",
    inputSchema: {
      type: "object",
      properties: { finding_id: { type: "string", description: "The finding's id from pentest_findings." } },
      required: ["finding_id"],
    },
  },
];

async function pentestTool(name: string, args: Record<string, unknown>) {
  const text = (t: string, structured?: unknown, isError = false) => ({
    content: [{ type: "text", text: t }],
    ...(structured ? { structuredContent: structured as Record<string, unknown> } : {}),
    ...(isError ? { isError: true } : {}),
  });
  try {
    switch (name) {
      case "list_pentest_projects": {
        const projects = await call<Json[]>("/pentest/engagements", undefined, "GET");
        const live = projects.filter((p) => p.status !== "archived");
        if (!live.length) {
          return text(
            "No pentest projects yet. In the Qopanza dashboard, open Pentest, create a project for " +
              "your app's domain, prove you own it (a DNS record or a file), then sign an authorization " +
              `under New assessment: ${DASHBOARD}`,
            { projects: [] },
          );
        }
        return text("Pentest projects:\n" + live.map(projectLine).join("\n"), { projects: live });
      }
      case "start_pentest": {
        const run = await call<Json>(`/pentest/engagements/${pentestId(args, "project_id")}/runs`);
        return text("Pentest started.\n" + renderRun(run), run);
      }
      case "pentest_status": {
        const run = await call<Json>(`/pentest/runs/${pentestId(args, "run_id")}`, undefined, "GET");
        return text(renderRun(run), run);
      }
      case "pentest_findings": {
        const findings = await call<Json[]>(
          `/pentest/runs/${pentestId(args, "run_id")}/findings`,
          undefined,
          "GET",
        );
        return text(renderPentestFindings(findings), { findings });
      }
      case "retest_finding": {
        const run = await call<Json>(`/pentest/findings/${pentestId(args, "finding_id")}/retest`);
        return text("Retest started for that one finding.\n" + renderRun(run), run);
      }
    }
  } catch (error) {
    if (!(error instanceof ApiError)) throw error;
    if (error.status === 402) {
      return text(
        "Pentesting is not active on this Qopanza account. It is bought on its own: a $990 " +
          "assessment, a $499/month subscription, or pay as you go from $149 per test. See the " +
          `Pricing tab under Pentest in the dashboard: ${DASHBOARD}\n\n${error.message}`,
      );
    }
    if (error.status === 403) {
      return text(
        `${error.message}\n\nRunning a pentest needs an API key created by an admin of the account. ` +
          "Signing what may be tested always happens in the dashboard, by a person.",
        undefined,
        true,
      );
    }
    if (error.status === 404 || error.status === 422) {
      return text(`${error.message} Call list_pentest_projects for the right id.`, undefined, true);
    }
    if (error.status === 409) {
      return text(
        `${error.message}\n\nNothing was started. Fix this in the dashboard (${DASHBOARD}, ` +
          "Pentest), then try again.",
        undefined,
        true,
      );
    }
    throw error;
  }
  return text(`Unknown tool: ${name}`, undefined, true);
}

const SCAN_TOOLS = [
  {
    name: "scan_app_url",
    description:
      "Scan a deployed website for exposed API keys, database credentials and " +
      "missing security headers, given only its URL. Reads the JavaScript the " +
      "site actually serves, so anything found is ALREADY PUBLIC to every " +
      "visitor. Use this when the user asks whether their app is safe, secure, " +
      "or ready to launch, or mentions deploying. Works on Lovable, Bolt, v0, " +
      "Replit, Vercel and Netlify apps. Free on every plan: the score and every " +
      "problem by name and severity. Where each one is and how to fix it need " +
      "App Security.",
    inputSchema: {
      type: "object",
      properties: {
        url: {
          type: "string",
          description:
            "The site's address. A bare domain like myapp.lovable.app is fine.",
        },
      },
      required: ["url"],
    },
  },
  {
    name: "scan_app_code",
    description:
      "Scan one file's contents for hardcoded secrets (OpenAI, Stripe, AWS, " +
      "Supabase service keys) and database queries that let any visitor read " +
      "other people's rows. Use this while editing a file, or on files you just " +
      "wrote, before the user deploys. Free for names and severities; the " +
      "details and fixes need App Security.",
    inputSchema: {
      type: "object",
      properties: {
        filename: {
          type: "string",
          description: "Path of the file, used to judge whether it ships to the browser.",
        },
        content: { type: "string", description: "The file's contents." },
      },
      required: ["filename", "content"],
    },
  },
  {
    name: "get_fixes",
    description:
      "Get the exact changes that fix findings from a scan: code edits with " +
      "before/after, config files to create, SQL policies, and the console steps " +
      "a human must do. Pass the findings array from scan_app_url or " +
      "scan_app_code. Requires a paid plan (App Security or above); returns a " +
      "clear message explaining how to upgrade if the account is on Free.\n\n" +
      "IMPORTANT: steps have an `automatable` flag. Steps where it is false — " +
      "rotating a leaked key in the provider's dashboard, enabling RLS in " +
      "Supabase — CANNOT be done for the user. Never tell the user the problem " +
      "is fixed while any of those remain: a key removed from the code but not " +
      "rotated is still live and still public. Apply the automatable edits, then " +
      "list the manual steps and say plainly that they are outstanding.",
    inputSchema: {
      type: "object",
      properties: {
        findings: {
          type: "array",
          description: "The findings array returned by a scan tool, verbatim.",
          items: { type: "object" },
        },
        host: {
          type: "string",
          // Optional on purpose, and deliberately *not* a two-value enum.
          // An agent handed a choice between Vercel and Netlify will pick
          // one — that is what agents do — and the API would then return
          // a `vercel.json` for a Render site. Omitting this returns the
          // header values plus instructions that work anywhere, which is
          // the correct answer when nobody actually knows.
          enum: [
            "vercel",
            "netlify",
            "cloudflare_pages",
            "firebase",
            "render",
            "fly",
            "github_pages",
            "cloudfront",
            "s3",
            "digitalocean",
            "nginx",
            "other",
          ],
          description:
            "Where the app is deployed. OMIT THIS unless you actually know — " +
            "scan_app_url returns `detected_host`, read off the site's own " +
            "response headers; pass that value through if it is present. Do " +
            "not guess: a config file for the wrong platform is inert, and " +
            "the user will redeploy believing they are fixed. Omitted means " +
            "'unknown', which returns portable instructions instead.",
        },
      },
      required: ["findings"],
    },
  },
  {
    name: "scan_crypto",
    description:
      "Scan code for quantum-vulnerable cryptography (RSA, ECDSA, ECDH, MD5, " +
      "SHA-1) and report a quantum risk score. Use this when the user asks about " +
      "quantum safety, post-quantum readiness, or crypto compliance. Note: most " +
      "apps built on Lovable/Bolt/v0 have no cryptography of their own, so an " +
      "empty result here is normal and not a problem — prefer scan_app_url for " +
      "'is my app secure'. Free.",
    inputSchema: {
      type: "object",
      properties: {
        filename: { type: "string" },
        content: { type: "string" },
      },
      required: ["filename", "content"],
    },
  },
];

// Hints for MCP clients (Base44, Claude, Cursor) deciding what to allow
// without asking. They mirror the hosted server's annotations.
const READ_ONLY = new Set([
  "scan_app_url",
  "scan_app_code",
  "get_fixes",
  "scan_crypto",
  "list_pentest_projects",
  "pentest_status",
  "pentest_findings",
]);
const OPEN_WORLD = new Set(["scan_app_url", "start_pentest", "retest_finding"]);

const TOOLS = [...SCAN_TOOLS, ...PENTEST_TOOL_DEFS].map((tool) => ({
  ...tool,
  annotations: {
    readOnlyHint: READ_ONLY.has(tool.name),
    destructiveHint: false,
    idempotentHint: READ_ONLY.has(tool.name),
    openWorldHint: OPEN_WORLD.has(tool.name),
  },
}));

const server = new Server(
  { name: "qopanza", version: "0.2.0" },
  { capabilities: { tools: {} } },
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS }));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args = {} } = request.params;

  try {
    if (PENTEST_TOOLS.has(name)) return await pentestTool(name, args);
    switch (name) {
      case "scan_app_url": {
        const scan = await call<ScanResponse>("/app-scan/url", { url: args.url });
        return {
          content: [{ type: "text", text: renderScan(scan) }],
          structuredContent: scan as unknown as Record<string, unknown>,
        };
      }

      case "scan_app_code": {
        const scan = await call<ScanResponse>("/app-scan/code", {
          filename: args.filename,
          content: args.content,
        });
        return {
          content: [{ type: "text", text: renderScan(scan) }],
          structuredContent: scan as unknown as Record<string, unknown>,
        };
      }

      case "get_fixes": {
        const plan = await call<{
          remediations: Array<{
            title: string;
            summary: string;
            risk_if_ignored: string;
            steps: Array<{
              order: number;
              title: string;
              detail: string;
              automatable: boolean;
              file?: string | null;
              line?: number | null;
              before?: string | null;
              after?: string | null;
              create_file?: string | null;
              create_content?: string | null;
              console_url?: string | null;
            }>;
          }>;
          total: number;
          manual_steps_required: number;
          // `?? null`, never `?? "vercel"`. The fallback used to be a
          // literal "vercel", so an agent that sensibly declined to guess
          // had Vercel asserted on its behalf anyway.
        }>("/app-scan/fix", { findings: args.findings, host: args.host ?? null });

        const lines: string[] = [
          `${plan.total} fix${plan.total === 1 ? "" : "es"} generated.`,
          "",
        ];
        for (const remediation of plan.remediations) {
          lines.push(`## ${remediation.title}`);
          lines.push(remediation.summary);
          lines.push(`Risk if ignored: ${remediation.risk_if_ignored}`);
          for (const step of remediation.steps) {
            const tag = step.automatable ? "[you can do this]" : "[USER MUST DO THIS]";
            lines.push(`  ${step.order}. ${tag} ${step.title}`);
            lines.push(`     ${step.detail}`);
            if (step.file) lines.push(`     file: ${step.file}:${step.line ?? ""}`);
            if (step.create_file) lines.push(`     create: ${step.create_file}`);
            if (step.console_url) lines.push(`     go to: ${step.console_url}`);
            // The change itself. Without these an agent reading the text got
            // "Create netlify.toml" and no file, or "Add this to your server
            // code" and no code.
            if (step.before) lines.push("     before:", indented(step.before));
            if (step.after) lines.push("     after:", indented(step.after));
            if (step.create_content) {
              lines.push(step.create_file ? "     content:" : "     text:");
              lines.push(indented(step.create_content));
            }
          }
          lines.push("");
        }
        // Repeated at the end because a model summarising a long response
        // weights the last thing it read, and this is the sentence that
        // stops it reporting a half-done fix as finished.
        lines.push(
          `${plan.manual_steps_required} step(s) require the user and cannot be ` +
            `automated. The problem is NOT fixed until those are done — in ` +
            `particular, a leaked key that has not been rotated is still live.`,
        );

        return {
          content: [{ type: "text", text: lines.join("\n") }],
          structuredContent: plan as unknown as Record<string, unknown>,
        };
      }

      case "scan_crypto": {
        const scan = await call<Record<string, unknown>>("/scan/code", {
          filename: args.filename,
          content: args.content,
        });
        return {
          content: [{ type: "text", text: JSON.stringify(scan, null, 2) }],
          structuredContent: scan,
        };
      }

      default:
        return {
          content: [{ type: "text", text: `Unknown tool: ${name}` }],
          isError: true,
        };
    }
  } catch (error) {
    // 402 is the interesting one: it is not a failure, it is a price. The
    // model should relay it as an option rather than as an error the user
    // needs to debug, so it is phrased that way here.
    if (error instanceof ApiError && error.status === 402) {
      return {
        content: [
          {
            type: "text",
            text:
              `This needs a paid plan.\n\n${error.message}\n\n` +
              `The scan results you already have list every problem, where it ` +
              `is and why it matters — nothing was hidden. How to fix each one ` +
              `comes with App Security.`,
          },
        ],
      };
    }
    if (error instanceof ApiError && error.status === 401) {
      return {
        content: [
          {
            type: "text",
            text:
              "No valid API key. Set QOPANZA_API_KEY in this MCP server's " +
              "environment. A free key takes about a minute to create.",
          },
        ],
        isError: true,
      };
    }
    return {
      content: [
        {
          type: "text",
          text: `Scan failed: ${error instanceof Error ? error.message : String(error)}`,
        },
      ],
      isError: true,
    };
  }
});

async function main(): Promise<void> {
  // stdio, so the agent launches this as a subprocess. Nothing may be
  // written to stdout except protocol frames — a stray console.log
  // corrupts the stream and the server appears to hang.
  await server.connect(new StdioServerTransport());
  console.error(`Qopanza MCP server ready (api: ${BASE_URL})`);
}

main().catch((error) => {
  console.error("Fatal:", error);
  process.exit(1);
});
