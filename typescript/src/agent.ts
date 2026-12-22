/**
 * Connect an AI agent to Qopanza: prove who it is, and ask before it acts.
 *
 *   import { QopanzaAgent } from "qopanza";
 *
 *   const agent = QopanzaAgent.fromEnv();   // QOPANZA_AGENT_ID, QOPANZA_AGENT_KEY
 *
 *   if (await agent.allowed("refund", "invoice:inv_123", { amount_minor: 75000, currency: "USD" })) {
 *     await issueRefund();
 *   }
 *
 * Or guard a tool so the check cannot be forgotten:
 *
 *   const refund = agent.guard(
 *     "refund",
 *     {
 *       resource: (invoice: string, amount: number) => `invoice:${invoice}`,
 *       parameters: (invoice: string, amount: number) => ({ amount_minor: amount, currency: "USD" }),
 *     },
 *     async (invoice: string, amount: number) => issueRefund(invoice, amount),
 *   );
 *
 * - **Signs in**: signs a one-time challenge with the agent's ML-DSA key and
 *   trades it for a short-lived credential, refreshing it before it expires.
 *   The private key never leaves this process. When the agent is tied to
 *   where it runs, it also fetches that platform's identity token.
 * - **Asks**: `authorize` returns the signed decision. `allowed` is true only
 *   for an allow, and false on anything else, including a network error.
 * - **Approvals**: a request that needs a person shows up on the dashboard's
 *   Approvals tab. Pass `{ wait: true }` and the call waits for the answer
 *   (up to 15 minutes, or `{ wait: seconds }`), true only if they approved
 *   this exact request:
 *
 *     if (await agent.allowed("refund", "invoice:inv_123", { amount_minor: 75000, currency: "USD" }, { wait: true })) { ... }
 *
 *   Waiting reads the approval's status; it makes no decisions and opens no
 *   second approval. Without `wait`, asking again with the same request does
 *   the same: the same pending approval, then an allow, once, after approval.
 *
 * Signing uses @noble/post-quantum (pure JavaScript, FIPS 204 ML-DSA-65),
 * loaded only when an agent signs in, and needs Node 20.19 or later.
 */

import { QopanzaApiError } from "./client";

export const DEFAULT_API = "https://api.qopanza.com";
const DEFAULT_AUDIENCE = "qopanza";
// Refresh this many seconds before expiry, so no request races its own credential.
const REFRESH_MARGIN_SECONDS = 60;
/** How long `{ wait: true }` waits for a person, in seconds. */
export const DEFAULT_WAIT_SECONDS = 15 * 60;
const POLL_FIRST = 2;
const POLL_GROWTH = 1.5;
const POLL_MAX = 15;
const FINAL_APPROVAL_STATES = new Set(["approved", "denied", "expired", "consumed"]);

/** `wait: true` waits up to DEFAULT_WAIT_SECONDS for a person; a number is seconds. */
export interface WaitOption {
  wait?: boolean | number;
}

export interface AuthorizeOptions extends WaitOption {
  approvalId?: string;
  idempotencyKey?: string;
}

function waitSeconds(wait: boolean | number | undefined): number {
  if (wait === true) return DEFAULT_WAIT_SECONDS;
  return typeof wait === "number" && wait > 0 ? wait : 0;
}

export type Parameters = Record<string, string | number | boolean>;
export type Signer = (message: Uint8Array) => Uint8Array | Promise<Uint8Array>;
type FetchFn = typeof fetch;

export class AgentConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AgentConfigError";
  }
}

export interface AuthorizeRequest {
  action: string;
  resource: string;
  parameters: Parameters;
  approval_id?: string;
  idempotency_key?: string;
}

export interface Decision {
  outcome: "allow" | "deny" | "approval_required";
  allowed: boolean;
  needsApproval: boolean;
  reason: string;
  decisionId: string;
  approvalId: string | null;
  approvalExpiresAt: string | null;
  matchedRules: string[];
  receipt: string;
  signature: string;
  signingKeyId: string;
  replayed: boolean;
  /** What was asked, so `retry` can send exactly the same request. */
  request: AuthorizeRequest;
}

/** What /v1/inspect found in content an agent is about to read or send. */
/** Where inbound content came from, for `inspectInbound(..., { source })`. */
export type InspectSource = "web" | "email" | "document" | "tool_result" | "user" | "other";

export interface Inspection {
  verdict: "clean" | "review" | "block";
  blocked: boolean;
  findings: Record<string, unknown>[];
  note: string;
  /** Outbound only: the content with each finding replaced. */
  redacted: string | null;
}

export class NotAllowed extends Error {
  constructor(public readonly decision: Decision) {
    super(`${decision.outcome}: ${decision.reason}`);
    this.name = "NotAllowed";
  }
}

/** The exact bytes an agent signs to get a credential (docs/access.md). */
export function exchangeStatement(identityId: string, audience: string, nonce: string, issuedAt: number): Uint8Array {
  return new TextEncoder().encode(
    ["qopanza/credential-exchange/v1", identityId, audience, nonce, String(issuedAt)].join("\n"),
  );
}

async function mlDsaSigner(secretKey: Uint8Array): Promise<Signer> {
  let mod: { ml_dsa65: { sign: (msg: Uint8Array, secretKey: Uint8Array) => Uint8Array } };
  try {
    // A real dynamic import (tsconfig "module": "Node16" keeps it), so the
    // ESM-only library loads from this CommonJS build, and the rest of the
    // SDK never needs it.
    mod = await import("@noble/post-quantum/ml-dsa.js");
  } catch (err) {
    throw new AgentConfigError(
      "Signing in as an agent needs @noble/post-quantum, which installs with qopanza, and Node 20.19 or later. " +
        `(${err instanceof Error ? err.message : String(err)})`,
    );
  }
  return (message) => mod.ml_dsa65.sign(message, secretKey);
}

// ---- Where it runs -------------------------------------------------------------------

/** Fetches the platform identity token sent with each credential exchange. */
export interface Attestation {
  token(fetchFn: FetchFn): Promise<string>;
}

/** The workflow's OIDC token. The job needs `permissions: id-token: write`. */
export class GitHubActions implements Attestation {
  constructor(private readonly audience: string = DEFAULT_AUDIENCE) {}

  async token(fetchFn: FetchFn): Promise<string> {
    const url = process.env.ACTIONS_ID_TOKEN_REQUEST_URL;
    const bearer = process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
    if (!url || !bearer) {
      throw new AgentConfigError(
        "No GitHub Actions identity token is available. Add `permissions: id-token: write` to the job.",
      );
    }
    const resp = await fetchFn(`${url}${url.includes("?") ? "&" : "?"}audience=${encodeURIComponent(this.audience)}`, {
      headers: { Authorization: `bearer ${bearer}` },
    });
    if (!resp.ok) throw new AgentConfigError(`GitHub Actions refused an identity token (${resp.status}).`);
    return ((await resp.json()) as { value: string }).value;
  }
}

/** A job `id_tokens` entry, read from its environment variable. */
export class GitLabCI implements Attestation {
  constructor(private readonly variable: string = "QOPANZA_ATTESTATION") {}

  async token(): Promise<string> {
    const value = process.env[this.variable];
    if (!value) {
      throw new AgentConfigError(
        `No GitLab ID token in $${this.variable}. Add \`id_tokens: { ${this.variable}: { aud: qopanza } }\` to the job.`,
      );
    }
    return value;
  }
}

/** An identity token from the metadata server (Cloud Run, GKE, Compute Engine, Functions). */
export class GoogleCloud implements Attestation {
  static readonly URL = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity";

  constructor(private readonly audience: string = DEFAULT_AUDIENCE) {}

  async token(fetchFn: FetchFn): Promise<string> {
    const resp = await fetchFn(`${GoogleCloud.URL}?audience=${encodeURIComponent(this.audience)}&format=full`, {
      headers: { "Metadata-Flavor": "Google" },
    });
    if (!resp.ok) throw new AgentConfigError(`The Google metadata server refused an identity token (${resp.status}).`);
    return (await resp.text()).trim();
  }
}

const PLATFORMS: Record<string, (audience: string) => Attestation> = {
  github_actions: (aud) => new GitHubActions(aud),
  gitlab_ci: () => new GitLabCI(),
  google_cloud: (aud) => new GoogleCloud(aud),
};

// ---- The agent --------------------------------------------------------------------------

export interface QopanzaAgentOptions {
  identityId: string;
  /** Base64, as shown once at registration, or the raw bytes. Not needed with `signer`. */
  privateKey?: string | Uint8Array;
  /** Without /v1. Defaults to https://api.qopanza.com. */
  baseUrl?: string;
  audience?: string;
  /** Credential lifetime to ask for, in seconds (60-3600). */
  ttl?: number;
  attestation?: Attestation;
  /** Sign with a key held elsewhere (a KMS, an HSM). Replaces `privateKey`. */
  signer?: Signer;
  fetch?: FetchFn;
}

const EXCHANGE_HINT =
  "Check QOPANZA_AGENT_ID and QOPANZA_AGENT_KEY, that the agent is not revoked, and, if it is tied to where it " +
  "runs, that this is that workload.";

function nonce(): string {
  const bytes = new Uint8Array(24);
  globalThis.crypto.getRandomValues(bytes);
  return Buffer.from(bytes).toString("base64url");
}

async function raiseFor(resp: Response, hint = ""): Promise<void> {
  if (resp.ok) return;
  let detail = "";
  try {
    const body = (await resp.json()) as { detail?: unknown };
    detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
  } catch {
    detail = resp.statusText;
  }
  throw new QopanzaApiError(resp.status, hint ? `${detail} ${hint}` : detail);
}

export class QopanzaAgent {
  readonly identityId: string;
  readonly audience: string;
  private readonly root: string;
  private readonly ttl?: number;
  private readonly attestation?: Attestation;
  private readonly fetchFn: FetchFn;
  private signer: Promise<Signer>;
  private token: string | null = null;
  private expiresAt = 0;
  private signingIn: Promise<string> | null = null;
  /** Seconds. Replaceable in tests. */
  private sleep = (seconds: number) => new Promise<void>((resolve) => setTimeout(resolve, seconds * 1000));

  constructor(options: QopanzaAgentOptions) {
    if (!options.identityId) {
      throw new AgentConfigError("The agent ID is missing. Copy it from Access & agents → Agents.");
    }
    if (!options.signer && !options.privateKey) {
      throw new AgentConfigError("The agent's private key is missing (base64, as shown once at registration).");
    }
    this.identityId = options.identityId;
    this.audience = options.audience ?? DEFAULT_AUDIENCE;
    this.root = (options.baseUrl ?? DEFAULT_API).replace(/\/+$/, "").replace(/\/v1$/, "");
    this.ttl = options.ttl;
    this.attestation = options.attestation;
    this.fetchFn = options.fetch ?? ((...args) => fetch(...args));
    if (options.signer) {
      this.signer = Promise.resolve(options.signer);
    } else {
      const key = options.privateKey!;
      const bytes = typeof key === "string" ? new Uint8Array(Buffer.from(key, "base64")) : key;
      this.signer = mlDsaSigner(bytes);
      this.signer.catch(() => undefined); // reported when used, not as an unhandled rejection
    }
  }

  /** From QOPANZA_AGENT_ID, QOPANZA_AGENT_KEY, QOPANZA_BASE_URL and QOPANZA_ATTESTATION_PLATFORM. */
  static fromEnv(overrides: Partial<QopanzaAgentOptions> = {}): QopanzaAgent {
    const env = process.env;
    const platform = (env.QOPANZA_ATTESTATION_PLATFORM ?? "").trim();
    if (platform && !PLATFORMS[platform]) {
      throw new AgentConfigError(`QOPANZA_ATTESTATION_PLATFORM must be one of ${Object.keys(PLATFORMS).join(", ")}.`);
    }
    return new QopanzaAgent({
      identityId: env.QOPANZA_AGENT_ID ?? "",
      privateKey: env.QOPANZA_AGENT_KEY,
      baseUrl: env.QOPANZA_BASE_URL ?? DEFAULT_API,
      attestation: platform ? PLATFORMS[platform](env.QOPANZA_ATTESTATION_AUDIENCE ?? DEFAULT_AUDIENCE) : undefined,
      ...overrides,
    });
  }

  /** A live credential, signing in again when it is about to expire. Concurrent callers share one sign-in. */
  async credential(): Promise<string> {
    if (this.token && this.expiresAt - Date.now() / 1000 > REFRESH_MARGIN_SECONDS) return this.token;
    if (!this.signingIn) {
      this.signingIn = this.signIn().finally(() => {
        this.signingIn = null;
      });
    }
    return this.signingIn;
  }

  private async signIn(): Promise<string> {
    const sign = await this.signer;
    const n = nonce();
    const issuedAt = Math.floor(Date.now() / 1000);
    const signature = await sign(exchangeStatement(this.identityId, this.audience, n, issuedAt));
    const body: Record<string, unknown> = {
      identity_id: this.identityId,
      audience: this.audience,
      nonce: n,
      issued_at: issuedAt,
      signature: Buffer.from(signature).toString("base64"),
    };
    if (this.ttl) body.ttl = this.ttl;
    if (this.attestation) body.attestation_token = await this.attestation.token(this.fetchFn);
    const resp = await this.fetchFn(`${this.root}/v1/credentials/exchange`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    await raiseFor(resp, resp.status === 401 ? EXCHANGE_HINT : "");
    const data = (await resp.json()) as { access_token: string; expires_in: number };
    this.token = data.access_token;
    this.expiresAt = Date.now() / 1000 + data.expires_in;
    return this.token;
  }

  private async ask(request: AuthorizeRequest): Promise<Decision> {
    const send = async () =>
      this.fetchFn(`${this.root}/v1/authorize`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${await this.credential()}` },
        body: JSON.stringify(request),
      });
    let resp = await send();
    if (resp.status === 401) {
      // Revoked or expired early: sign in again once, then give up.
      this.token = null;
      resp = await send();
    }
    await raiseFor(resp);
    const d = (await resp.json()) as Record<string, unknown>;
    return {
      outcome: d.outcome as Decision["outcome"],
      allowed: Boolean(d.allowed),
      needsApproval: d.outcome === "approval_required",
      reason: String(d.reason ?? ""),
      decisionId: String(d.decision_id),
      approvalId: (d.approval_id as string | null) ?? null,
      approvalExpiresAt: (d.approval_expires_at as string | null) ?? null,
      matchedRules: (d.matched_rules as string[]) ?? [],
      receipt: String(d.receipt ?? ""),
      signature: String(d.signature ?? ""),
      signingKeyId: String(d.signing_key_id ?? ""),
      replayed: Boolean(d.replayed),
      request,
    };
  }

  /**
   * Ask whether the agent may do `action` on `resource`. Money is whole cents (75000 is $750.00).
   * `{ wait: true }` (or seconds): if a person must approve, wait for their answer and return it.
   */
  async authorize(
    action: string,
    resource: string,
    parameters: Parameters = {},
    options: AuthorizeOptions = {},
  ): Promise<Decision> {
    const request: AuthorizeRequest = { action, resource, parameters };
    if (options.approvalId) request.approval_id = options.approvalId;
    if (options.idempotencyKey) request.idempotency_key = options.idempotencyKey;
    const decision = await this.ask(request);
    const timeout = waitSeconds(options.wait);
    return timeout && decision.needsApproval ? this.waitForApproval(decision, { timeout }) : decision;
  }

  /** True only for an allow. Fails closed: any error, refusal or pending approval is false. */
  async allowed(action: string, resource: string, parameters: Parameters = {}, options: WaitOption = {}): Promise<boolean> {
    try {
      return (await this.authorize(action, resource, parameters, options)).allowed;
    } catch {
      return false;
    }
  }

  /** Like authorize, but throws NotAllowed unless the answer is an allow. */
  async require(action: string, resource: string, parameters: Parameters = {}, options: WaitOption = {}): Promise<Decision> {
    const decision = await this.authorize(action, resource, parameters, options);
    if (!decision.allowed) throw new NotAllowed(decision);
    return decision;
  }

  private async inspect(body: Record<string, unknown>): Promise<Inspection> {
    const send = async () =>
      this.fetchFn(`${this.root}/v1/inspect`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${await this.credential()}` },
        body: JSON.stringify(body),
      });
    let resp = await send();
    if (resp.status === 401) {
      this.token = null;
      resp = await send();
    }
    await raiseFor(resp);
    const d = (await resp.json()) as Record<string, unknown>;
    return {
      verdict: d.verdict as Inspection["verdict"],
      blocked: d.verdict === "block",
      findings: (d.findings as Record<string, unknown>[]) ?? [],
      note: String(d.note ?? ""),
      redacted: (d.redacted as string | null) ?? null,
    };
  }

  /**
   * Before the agent reads it (a page, an email, a document, a tool result): instructions hidden in it?
   * `source` is one of "web", "email", "document", "tool_result", "user" or "other".
   * `blocked` means do not pass it to the model. Pattern-based: keep each action behind `authorize` too.
   */
  inspectInbound(content: string, options: { source?: InspectSource } = {}): Promise<Inspection> {
    return this.inspect({ content, direction: "inbound", ...(options.source ? { source: options.source } : {}) });
  }

  /** Before the agent sends it: secrets or personal data in it? `redacted` is the safe version. */
  inspectOutbound(content: string, options: { ignore?: string[] } = {}): Promise<Inspection> {
    return this.inspect({ content, direction: "outbound", ...(options.ignore?.length ? { ignore: options.ignore } : {}) });
  }

  /** The MCP endpoint for a server registered with Qopanza's gateway (Access & agents → MCP servers). */
  mcpGatewayUrl(serverId: string): string {
    return `${this.root}/v1/mcp/servers/${encodeURIComponent(serverId)}/gateway`;
  }

  /** Headers for an MCP client talking to the gateway: this agent's live credential, refreshed as needed. */
  async mcpHeaders(): Promise<Record<string, string>> {
    return { Authorization: `Bearer ${await this.credential()}` };
  }

  /** pending, approved, denied, expired or consumed. Reading it decides nothing. */
  async approvalStatus(approvalId: string): Promise<string> {
    const send = async () =>
      this.fetchFn(`${this.root}/v1/authorize/approvals/${encodeURIComponent(approvalId)}`, {
        headers: { Authorization: `Bearer ${await this.credential()}` },
      });
    let resp = await send();
    if (resp.status === 401) {
      this.token = null;
      resp = await send();
    }
    await raiseFor(resp);
    return String(((await resp.json()) as { status: unknown }).status);
  }

  /**
   * Wait until a person answers, then return Qopanza's signed answer for this exact request:
   * an allow only if they approved it. If nobody answers within `timeout` seconds, the
   * still-pending decision comes back (not allowed); asking again later picks it up.
   */
  async waitForApproval(decision: Decision, options: { timeout?: number } = {}): Promise<Decision> {
    if (!decision.needsApproval || !decision.approvalId) return decision;
    const deadline = Date.now() / 1000 + (options.timeout ?? DEFAULT_WAIT_SECONDS);
    let interval = POLL_FIRST;
    for (;;) {
      if (FINAL_APPROVAL_STATES.has(await this.approvalStatus(decision.approvalId))) return this.retry(decision);
      const left = deadline - Date.now() / 1000;
      if (left <= 0) return decision;
      await this.sleep(Math.min(interval, left));
      interval = Math.min(interval * POLL_GROWTH, POLL_MAX);
    }
  }

  /** After a person approved it: the exact same request, with its approval. Works once. */
  retry(decision: Decision): Promise<Decision> {
    if (!decision.approvalId) {
      return Promise.reject(new Error("This decision did not ask for an approval, so there is nothing to retry with."));
    }
    return this.ask({ ...decision.request, approval_id: decision.approvalId });
  }

  /** Wrap a tool so it runs only when Qopanza allows it; otherwise it throws NotAllowed. */
  guard<A extends unknown[], R>(
    action: string,
    spec: {
      resource: string | ((...args: A) => string);
      parameters?: Parameters | ((...args: A) => Parameters);
      /** Wait for a person when the action needs approval. */
      wait?: boolean | number;
    },
    fn: (...args: A) => R | Promise<R>,
  ): (...args: A) => Promise<R> {
    return async (...args: A) => {
      const resource = typeof spec.resource === "function" ? spec.resource(...args) : spec.resource;
      const parameters = typeof spec.parameters === "function" ? spec.parameters(...args) : (spec.parameters ?? {});
      await this.require(action, resource, parameters, { wait: spec.wait });
      return fn(...args);
    };
  }
}
