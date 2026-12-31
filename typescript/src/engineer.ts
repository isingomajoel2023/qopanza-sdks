/**
 * The AI Security Engineer, from your code or your pipeline.
 *
 *   const client = new QopanzaClient({ apiKey });
 *   const review = await client.engineer.reviewFolder(".");
 *   for (const risk of review.risks) console.log(risk.severity, risk.path, risk.title);
 *
 *   await client.engineer.ask("Is our refund flow safe?");
 *
 * The key must be made by an admin of your account. It can give the engineer
 * work and read what it finds. Hiring it, approving what it asks, signing a
 * test and accepting a risk are done by a person, in the dashboard.
 */

import path from "node:path";
import { collectCode, type CodeFile } from "./code";

type Wire = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
type Request = <T>(method: string, path: string, body?: unknown, timeoutMs?: number) => Promise<T>;

export interface EngineerRisk {
  id: string;
  /** The app it concerns, when it is about one. */
  app: string | null;
  category: string;
  severity: "critical" | "high" | "medium" | "low";
  title: string;
  repository: string;
  path: string;
  line: number;
  evidence: string;
  why: string;
  /** The change to make. */
  recommendation: string;
  /** The engineer can fix it with a pull request (`fixRisk`). */
  fixInCode: boolean;
  status: "open" | "fixing" | "fixed" | "accepted";
  /** The pull request that fixes it, when there is one. */
  link: string;
}

export interface CodeReview {
  id: string;
  name: string;
  status: "queued" | "working" | "done" | "failed";
  files: number;
  /** Files that were sent but not kept: secrets, builds, or not code. */
  leftOut: string[];
  summary: string;
  risks: EngineerRisk[];
  /** Risks from earlier reviews whose code is gone. */
  closed: string[];
}

export interface EngineerJob {
  id: string;
  title: string;
  /** "you" when somebody asked for it, "duty" for its standing jobs. */
  source: string;
  schedule: string;
  status: string;
  result: string;
}

export interface AssignmentProblem {
  title: string;
  severity: string;
  where: string;
  order: number;
  whyThisOrder: string;
  state: "todo" | "waiting" | "merged" | "verified" | "person" | "declined";
  note: string;
  /** What proved it fixed. */
  proof: string;
  approvedBy: string;
  /** Its pull request. */
  link: string;
}

/** One app, from finding its problems to proving they are gone. */
export interface AssignmentSummary {
  id: string;
  app: string;
  title: string;
  status: "finding" | "fixing" | "waiting" | "verifying" | "done" | "cancelled";
  /** What it is doing or waiting for now. */
  note: string;
  found: number;
  proven: number;
}

export interface Assignment extends AssignmentSummary {
  problems: AssignmentProblem[];
  /** Every step, with who did it: "engineer", or a person's email. */
  events: { at: string; who: string; text: string }[];
  report: string;
}

export interface EngineerValue {
  /** Problems proven fixed. */
  resolved: number;
  /** From the first time it was seen to the proof. */
  medianHoursToFix: number | null;
  medianHoursWaitingForYou: number | null;
  /** An estimate, from the hours set in the dashboard. */
  hoursSaved: number;
}

export interface EngineerAnswer {
  reply: string;
  jobs: EngineerJob[];
}

export interface EngineerStatus {
  /** The plan includes it. */
  eligible: boolean;
  hired: boolean;
  status: string | null;
  apps: string[];
  /** How many things wait for a person's yes. */
  waiting: number;
}

export interface WaitingItem {
  id: string;
  title: string;
  detail: string;
}

export interface SecurityIncidentSummary {
  id: string;
  number: number;
  title: string;
  severity: string;
  phase: string;
  verdict: string;
  summary: string;
  detectedAt: string;
}

export interface SecurityEventInput {
  /** What happened, for example "sign_in" or "customers_exported". */
  action: string;
  outcome?: "success" | "failure" | "denied";
  actor?: string;
  target?: string;
  ip?: string;
  country?: string;
  device?: string;
  data?: Record<string, unknown>;
  /** Your id for it, so sending it twice keeps it once. */
  id?: string;
  occurredAt?: string;
}

export interface ReviewOptions {
  /** What the code is, for example the repository. Use the same name each time. */
  name?: string;
  /** What to look at in particular. */
  question?: string;
}

export interface WaitForReviewOptions {
  /** Give up after this long (default 30 minutes); the review goes on. */
  timeoutMs?: number;
  /** How often to ask (default 10 s). */
  pollMs?: number;
  onProgress?: (review: CodeReview) => void;
}

function toRisk(r: Wire): EngineerRisk {
  return {
    id: r.id, app: r.app ?? null, category: r.category, severity: r.severity, title: r.title,
    repository: r.repository, path: r.path, line: r.line, evidence: r.evidence, why: r.why,
    recommendation: r.recommendation, fixInCode: r.fix_in_code, status: r.status, link: r.link,
  };
}

function toReview(r: Wire): CodeReview {
  return {
    id: r.id, name: r.name, status: r.status, files: r.files, leftOut: r.left_out, summary: r.summary,
    risks: r.risks.map(toRisk), closed: r.closed,
  };
}

function toJob(j: Wire): EngineerJob {
  return { id: j.id, title: j.title, source: j.source, schedule: j.schedule, status: j.status, result: j.result };
}

function toAssignmentSummary(a: Wire): AssignmentSummary {
  return { id: a.id, app: a.app, title: a.title, status: a.status, note: a.note, found: a.found, proven: a.proven };
}

function toAssignment(a: Wire): Assignment {
  return {
    ...toAssignmentSummary(a),
    problems: a.problems.map((p: Wire) => ({
      title: p.title, severity: p.severity, where: p.where, order: p.order, whyThisOrder: p.why_this_order,
      state: p.state, note: p.note, proof: p.proof, approvedBy: p.approved_by, link: p.link,
    })),
    events: a.events.map((e: Wire) => ({ at: e.at, who: e.who, text: e.text })),
    report: a.report,
  };
}

export class Engineer {
  constructor(private readonly request: Request) {}

  // -- reviewing code -----------------------------------------------------

  /** Send code to be reviewed. Returns at once; see `waitForReview`. */
  async reviewCode(files: CodeFile[], options: ReviewOptions = {}): Promise<CodeReview> {
    const body = { name: options.name ?? "your code", question: options.question ?? "", files };
    return toReview(await this.request<Wire>("POST", "/engineer/code-reviews", body, 120_000));
  }

  async getReview(reviewId: string): Promise<CodeReview> {
    return toReview(await this.request<Wire>("GET", `/engineer/code-reviews/${encodeURIComponent(reviewId)}`));
  }

  /** Wait until the review is done or failed. Throws when the timeout passes first; the review goes on. */
  async waitForReview(reviewId: string, options: WaitForReviewOptions = {}): Promise<CodeReview> {
    const deadline = Date.now() + (options.timeoutMs ?? 1_800_000);
    for (;;) {
      const review = await this.getReview(reviewId);
      options.onProgress?.(review);
      if (review.status !== "queued" && review.status !== "working") return review;
      if (Date.now() >= deadline) throw new Error(`Review ${reviewId} still ${review.status} at the timeout`);
      await new Promise((resolve) => setTimeout(resolve, options.pollMs ?? 10_000));
    }
  }

  /** Review a project on this machine and wait for the result. Secrets and ignored files are not sent. */
  async reviewFolder(folder = ".", options: ReviewOptions & WaitForReviewOptions = {}): Promise<CodeReview> {
    const { files } = await collectCode(folder);
    if (!files.length) throw new Error("There is no code to review there.");
    const sent = await this.reviewCode(files, { ...options, name: options.name ?? path.basename(path.resolve(folder)) });
    return this.waitForReview(sent.id, options);
  }

  // -- giving it work -----------------------------------------------------

  /** Tell it what you need, in your own words. It answers, and starts within a minute (`jobs`). */
  async ask(text: string): Promise<EngineerAnswer> {
    const said = await this.request<Wire>("POST", "/engineer/messages", { text }, 90_000);
    return { reply: said.reply, jobs: said.jobs.map(toJob) };
  }

  /** Its list: what you asked for with what came of it, and its standing jobs. */
  async jobs(): Promise<EngineerJob[]> {
    return (await this.request<Wire[]>("GET", "/engineer/jobs")).map(toJob);
  }

  /**
   * Put it in charge of an app, start to finish: find, decide, fix, prove, report. `app` is its address.
   * It works by itself and stops only for a person's yes. Follow it with `assignment`.
   */
  async assign(app: string, instruction = ""): Promise<Assignment> {
    return toAssignment(await this.request<Wire>("POST", "/engineer/assignments", { app, instruction }));
  }

  /** Its assignments, newest first. */
  async assignments(): Promise<AssignmentSummary[]> {
    return (await this.request<Wire[]>("GET", "/engineer/assignments")).map(toAssignmentSummary);
  }

  /** One assignment: every problem with why it came in that order and what proved it fixed, and every step. */
  async assignment(id: string): Promise<Assignment> {
    return toAssignment(await this.request<Wire>("GET", `/engineer/assignments/${encodeURIComponent(id)}`));
  }

  /** Problems proven fixed, how long that took, and an estimate of the hours it saved. */
  async value(days = 30): Promise<EngineerValue> {
    const v = await this.request<Wire>("GET", `/engineer/value?days=${days}`);
    return {
      resolved: v.resolved, medianHoursToFix: v.median_hours_to_fix ?? null,
      medianHoursWaitingForYou: v.median_hours_waiting_for_you ?? null, hoursSaved: v.hours_saved,
    };
  }

  /** Tell it you deployed: it learns what changed and tests that app next. */
  async deployed(host?: string): Promise<void> {
    await this.request("POST", "/engineer/deploys", { host: host ?? null });
  }

  // -- what it knows ------------------------------------------------------

  async status(): Promise<EngineerStatus> {
    const s = await this.request<Wire>("GET", "/engineer");
    return {
      eligible: s.eligible, hired: s.hired, status: s.status ?? null, waiting: s.waiting,
      apps: s.projects.filter((p: Wire) => p.covered).map((p: Wire) => p.host),
    };
  }

  /** What needs a person's yes. Answer it in the dashboard. */
  async waitingForYou(): Promise<WaitingItem[]> {
    const rows = await this.request<Wire[]>("GET", "/engineer/activity?status=needs_approval");
    return rows.filter((r) => r.needs === "approval").map((r) => ({ id: r.id, title: r.title, detail: r.detail }));
  }

  /** The open risks it found by reading and reasoning, most serious first. */
  async risks(): Promise<EngineerRisk[]> {
    const rows = await this.request<Wire[]>("GET", "/engineer/risks");
    return rows.map(toRisk).filter((r) => r.status === "open" || r.status === "fixing");
  }

  /** Have it write the fix, as a pull request that a person merges. Needs GitHub connected. */
  async fixRisk(riskId: string): Promise<EngineerJob> {
    return toJob(await this.request<Wire>("POST", `/engineer/risks/${encodeURIComponent(riskId)}/fix`));
  }

  /** Say you fixed it. It looks again at its next review. */
  async markFixed(riskId: string): Promise<EngineerRisk> {
    return toRisk(await this.request<Wire>("PATCH", `/engineer/risks/${encodeURIComponent(riskId)}`, { status: "fixed" }));
  }

  /** Its report for the last `hours` (up to 168). */
  async report(hours = 24): Promise<{ headline: string; text: string }> {
    return this.request("GET", `/engineer/report?hours=${hours}`);
  }

  // -- attacks ------------------------------------------------------------

  /** Attacks it is handling or handled, newest first. */
  async incidents(state: "open" | "closed" | "all" = "all"): Promise<SecurityIncidentSummary[]> {
    const rows = await this.request<Wire[]>("GET", `/secops/incidents?state=${state}`);
    return rows.map((i) => ({
      id: i.id, number: i.number, title: i.title, severity: i.severity, phase: i.phase, verdict: i.verdict,
      summary: i.summary, detectedAt: i.detected_at,
    }));
  }

  /** Something happened (a stolen laptop, a hacked account): it opens an incident within a minute. */
  async reportIncident(text: string): Promise<void> {
    await this.request("POST", "/secops/incidents", { text });
  }

  /** Send what happens in your app (sign-ins, exports, role changes) for it to watch. Up to 500 at a time. */
  async sendEvents(events: SecurityEventInput[]): Promise<void> {
    await this.request("POST", "/secops/events", events.map(({ occurredAt, ...e }) => ({ ...e, occurred_at: occurredAt })));
  }

  /** Ask before giving someone, or an AI agent, a restricted account or data. False when they may not. */
  async mayUse(who: string, what: string): Promise<boolean> {
    return (await this.request<Wire>("POST", "/access/restricted/check", { who, resource: what })).allowed === true;
  }
}
