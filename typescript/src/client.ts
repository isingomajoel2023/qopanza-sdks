/**
 * TypeScript/JavaScript client for the Qopanza API: the AI Security Engineer
 * (`client.engineer`), pentests, and post-quantum keys, encryption and
 * signing. Billing, usage, support and webhooks are in the dashboard.
 *
 * Create an API key in the dashboard, under API Keys: https://qopanza.com/go/keys
 *
 * Targets Node.js 18+ (relies on the global `fetch`/`AbortController`).
 * Not intended for browser use — it holds a secret API key, which
 * belongs server-side, same as this API's other SDKs.
 */

import { Engineer } from "./engineer";

export const DEFAULT_BASE_URL = "https://api.qopanza.com";

export class QopanzaApiError extends Error {
  readonly statusCode: number;
  readonly detail: string;

  constructor(statusCode: number, detail: string) {
    super(`[${statusCode}] ${detail}`);
    this.name = "QopanzaApiError";
    this.statusCode = statusCode;
    this.detail = detail;
  }
}

export type KeyPurpose = "kem" | "signature";

export interface KeyResponse {
  id: string;
  purpose: KeyPurpose;
  algorithm: string;
  backend: string;
  publicKey: string; // base64
  createdAt: string;
  label: string | null;
  expiresAt: string | null;
}

export interface EncryptResult {
  keyId: string;
  ciphertextKem: string; // base64
  ciphertextPayload: string; // base64
  nonce: string; // base64
  backend: string;
}

export interface SignResult {
  keyId: string;
  signature: string; // base64
  backend: string;
}

export interface AnalysisFinding {
  severity: "info" | "low" | "medium" | "high" | "critical";
  ruleId: string;
  title: string;
  detail: string;
  recommendation: string;
}

export interface AnalyzeResult {
  findings: AnalysisFinding[];
  summary: string;
  generatedBy: string; // "rules" | "rules+ai"
}

export interface QopanzaClientOptions {
  /** Only for a backend you run yourself. Default: https://api.qopanza.com */
  baseUrl?: string;
  apiKey?: string;
  timeoutMs?: number;
}

function b64encode(data: Uint8Array): string {
  return Buffer.from(data).toString("base64");
}

function b64decode(data: string): Uint8Array {
  return new Uint8Array(Buffer.from(data, "base64"));
}

/** Wire-format (snake_case) shapes returned by the API, before we map
 * them into the camelCase types this SDK exposes. */
interface KeyResponseWire {
  id: string;
  purpose: KeyPurpose;
  algorithm: string;
  backend: string;
  public_key: string;
  created_at: string;
  label: string | null;
  expires_at: string | null;
}

interface EncryptResponseWire {
  key_id: string;
  ciphertext_kem: string;
  ciphertext_payload: string;
  nonce: string;
  backend: string;
}

interface SignResponseWire {
  key_id: string;
  signature: string;
  backend: string;
}

interface AnalyzeResponseWire {
  findings: { severity: string; rule_id: string; title: string; detail: string; recommendation: string }[];
  summary: string;
  generated_by: string;
}

// -- Pentest ----------------------------------------------------------------

export type PentestSeverity = "critical" | "high" | "medium" | "low" | "info";

export interface PentestProject {
  id: string;
  label: string;
  primaryHost: string;
  targetKind: string;
  environment: string;
  status: string;
  verified: boolean;
  /** End of the signed authorization's window, or null when nothing is signed. */
  authorizedUntil: string | null;
}

export interface PentestRun {
  id: string;
  projectId: string;
  status: "queued" | "running" | "completed" | "stopped" | string;
  stopReason: string | null;
  requestsMade: number;
  findings: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  startedAt: string | null;
  endedAt: string | null;
}

export interface PentestReportFinding {
  severity: PentestSeverity;
  title: string;
  location: string;
  evidence: string;
  reproduction: string;
  remediation: string;
}

export interface PentestReport {
  id: string;
  slug: string;
  targetHost: string;
  environment: string;
  signatureValid: boolean;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  total: number;
  soc2Controls: string[];
  iso27001Controls: string[];
  findings: PentestReportFinding[];
}

export interface WaitForPentestOptions {
  /** Give up after this long (default 1 hour); the run keeps going on the server. */
  timeoutMs?: number;
  /** How often to poll (default 10 s). */
  pollMs?: number;
  onProgress?: (run: PentestRun) => void;
}

type Wire = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

function fromRunWire(r: Wire): PentestRun {
  return {
    id: r.id, projectId: r.engagement_id, status: r.status, stopReason: r.stop_reason ?? null,
    requestsMade: r.requests_made, findings: r.findings, critical: r.critical ?? 0, high: r.high ?? 0,
    medium: r.medium ?? 0, low: r.low ?? 0, info: r.info ?? 0,
    startedAt: r.started_at ?? null, endedAt: r.ended_at ?? null,
  };
}

function fromReportWire(r: Wire): PentestReport {
  return {
    id: r.id, slug: r.slug, targetHost: r.target_host, environment: r.environment,
    signatureValid: r.signature_valid, critical: r.critical, high: r.high, medium: r.medium, low: r.low,
    info: r.info, total: r.total, soc2Controls: r.soc2_controls ?? [], iso27001Controls: r.iso27001_controls ?? [],
    findings: (r.findings ?? []).map((f: Wire) => ({
      severity: f.severity, title: f.title, location: f.location, evidence: f.evidence,
      reproduction: f.reproduction, remediation: f.remediation,
    })),
  };
}

export class QopanzaClient {
  private readonly baseUrl: string;
  private readonly apiKey?: string;
  private readonly timeoutMs: number;
  /** The AI Security Engineer: reviews, jobs, risks, incidents. */
  readonly engineer: Engineer;

  constructor(options: QopanzaClientOptions = {}) {
    this.baseUrl = `${(options.baseUrl ?? DEFAULT_BASE_URL).replace(/\/$/, "")}/v1`;
    this.apiKey = options.apiKey;
    this.timeoutMs = options.timeoutMs ?? 15_000;
    this.engineer = new Engineer((method, path, body, timeoutMs) => this.request(method, path, body, timeoutMs));
  }

  private async request<T>(method: string, path: string, body?: unknown, timeoutMs = this.timeoutMs): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    let resp: Response;
    try {
      resp = await fetch(`${this.baseUrl}${path}`, {
        method,
        headers: {
          "Content-Type": "application/json",
          ...(this.apiKey ? { "X-API-Key": this.apiKey } : {}),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }

    const text = await resp.text();
    let data: unknown;
    try {
      data = text.length > 0 ? JSON.parse(text) : undefined;
    } catch {
      // Not from the API: a proxy's error page.
      throw new QopanzaApiError(resp.status, text.slice(0, 200));
    }

    if (!resp.ok) {
      const detail =
        data && typeof data === "object" && "detail" in data ? String((data as { detail: unknown }).detail) : text;
      throw new QopanzaApiError(resp.status, detail);
    }
    return data as T;
  }

  // -- Keys -------------------------------------------------------------

  async createKey(purpose: KeyPurpose, label?: string): Promise<KeyResponse> {
    const resp = await this.request<KeyResponseWire>("POST", "/keys", { purpose, label: label ?? null });
    return fromKeyWire(resp);
  }

  async getKey(keyId: string): Promise<KeyResponse> {
    const resp = await this.request<KeyResponseWire>("GET", `/keys/${keyId}`);
    return fromKeyWire(resp);
  }

  // -- Encrypt / Decrypt -------------------------------------------------

  async encrypt(keyId: string, plaintext: Uint8Array): Promise<EncryptResult> {
    const resp = await this.request<EncryptResponseWire>("POST", "/encrypt", {
      key_id: keyId,
      plaintext: b64encode(plaintext),
    });
    return {
      keyId: resp.key_id,
      ciphertextKem: resp.ciphertext_kem,
      ciphertextPayload: resp.ciphertext_payload,
      nonce: resp.nonce,
      backend: resp.backend,
    };
  }

  async decrypt(enc: EncryptResult): Promise<Uint8Array> {
    const resp = await this.request<{ plaintext: string }>("POST", "/decrypt", {
      key_id: enc.keyId,
      ciphertext_kem: enc.ciphertextKem,
      ciphertext_payload: enc.ciphertextPayload,
      nonce: enc.nonce,
    });
    return b64decode(resp.plaintext);
  }

  // -- Sign / Verify ------------------------------------------------------

  async sign(keyId: string, message: Uint8Array): Promise<SignResult> {
    const resp = await this.request<SignResponseWire>("POST", "/sign", {
      key_id: keyId,
      message: b64encode(message),
    });
    return { keyId: resp.key_id, signature: resp.signature, backend: resp.backend };
  }

  async verify(keyId: string, message: Uint8Array, signature: string): Promise<boolean> {
    const resp = await this.request<{ valid: boolean }>("POST", "/verify", {
      key_id: keyId,
      message: b64encode(message),
      signature,
    });
    return resp.valid;
  }

  // -- AI analysis ----------------------------------------------------------

  async analyze(context: Record<string, unknown>): Promise<AnalyzeResult> {
    const resp = await this.request<AnalyzeResponseWire>("POST", "/analyze", { context });
    return {
      findings: resp.findings.map((f) => ({
        severity: f.severity as AnalysisFinding["severity"],
        ruleId: f.rule_id,
        title: f.title,
        detail: f.detail,
        recommendation: f.recommendation,
      })),
      summary: resp.summary,
      generatedBy: resp.generated_by,
    };
  }
  // -- Pentest ----------------------------------------------------------
  // An admin proves ownership and signs the authorization (scope, window,
  // request rate) in the dashboard. Under it, an API key created by an admin
  // can start runs, upload app builds, write reports and retest, e.g. from
  // CI on every deploy. A key can never sign, widen or revoke it.

  async listPentestProjects(): Promise<PentestProject[]> {
    const rows = await this.request<Wire[]>("GET", "/pentest/engagements");
    return rows.map((p) => ({
      id: p.id, label: p.label, primaryHost: p.primary_host, targetKind: p.target_kind,
      environment: p.environment, status: p.status, verified: p.verified,
      authorizedUntil: p.authorization?.window_end ?? null,
    }));
  }

  /** Start an assessment under the project's signed authorization. */
  async startPentest(projectId: string): Promise<PentestRun> {
    return fromRunWire(await this.request<Wire>("POST", `/pentest/engagements/${encodeURIComponent(projectId)}/runs`));
  }

  async getPentestRun(runId: string): Promise<PentestRun> {
    return fromRunWire(await this.request<Wire>("GET", `/pentest/runs/${encodeURIComponent(runId)}`));
  }

  async stopPentest(runId: string): Promise<PentestRun> {
    return fromRunWire(await this.request<Wire>("POST", `/pentest/runs/${encodeURIComponent(runId)}/stop`));
  }

  /** Poll until the run has finished (completed or stopped). Throws when the timeout passes first. */
  async waitForPentest(runId: string, options: WaitForPentestOptions = {}): Promise<PentestRun> {
    const deadline = Date.now() + (options.timeoutMs ?? 3_600_000);
    const pollMs = options.pollMs ?? 10_000;
    for (;;) {
      const run = await this.getPentestRun(runId);
      options.onProgress?.(run);
      if (run.status !== "queued" && run.status !== "running") return run;
      if (Date.now() >= deadline) throw new Error(`Pentest run ${runId} still ${run.status} at the timeout`);
      await new Promise((resolve) => setTimeout(resolve, pollMs));
    }
  }

  /** The run's signed report with every finding, generated on first request. */
  async pentestReport(runId: string): Promise<PentestReport> {
    const path = `/pentest/runs/${encodeURIComponent(runId)}/report`;
    try {
      return fromReportWire(await this.request<Wire>("GET", path));
    } catch (err) {
      if (!(err instanceof QopanzaApiError) || err.statusCode !== 404) throw err;
    }
    return fromReportWire(await this.request<Wire>("POST", path));
  }

  /** Run the same assessment again to confirm fixes. */
  async retestPentest(runId: string): Promise<PentestRun> {
    return fromRunWire(await this.request<Wire>("POST", `/pentest/runs/${encodeURIComponent(runId)}/retest`));
  }

  /**
   * Analyse an Android .apk or iOS .ipa for a mobile project. The build is
   * read, never run. Calling this confirms it is your app, or one you are
   * authorized to test.
   */
  async uploadAppBuild(projectId: string, build: Blob | Uint8Array, filename: string): Promise<{ run: PentestRun; platform: string; appId: string; endpoints: string[] }> {
    const form = new FormData();
    const blob = build instanceof Blob ? build : new Blob([new Uint8Array(build)]);
    form.append("file", blob, filename);
    form.append("i_own_this_app", "true");
    const resp = await fetch(`${this.baseUrl}/pentest/engagements/${encodeURIComponent(projectId)}/builds`, {
      method: "POST",
      headers: this.apiKey ? { "X-API-Key": this.apiKey } : {},
      body: form,
    });
    const text = await resp.text();
    const data = text ? JSON.parse(text) : undefined;
    if (!resp.ok) {
      throw new QopanzaApiError(resp.status, data && typeof data === "object" && "detail" in data ? String(data.detail) : text);
    }
    return { run: fromRunWire(data.run), platform: data.platform, appId: data.app_id, endpoints: data.endpoints ?? [] };
  }
}

function fromKeyWire(resp: KeyResponseWire): KeyResponse {
  return {
    id: resp.id,
    purpose: resp.purpose,
    algorithm: resp.algorithm,
    backend: resp.backend,
    publicKey: resp.public_key,
    createdAt: resp.created_at,
    label: resp.label,
    expiresAt: resp.expires_at,
  };
}
