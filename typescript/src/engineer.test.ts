import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";

import { DEFAULT_BASE_URL, QopanzaClient, collectCode } from "./index";

const RISK = {
  id: "r1", app: null, category: "Business logic", severity: "critical", title: "Anyone can refund", repository: "shop",
  path: "api/refund.ts", line: 3, evidence: "x", why: "y", recommendation: "z", fix_in_code: false, status: "open",
  link: "",
};

function project(): string {
  const dir = mkdtempSync(path.join(tmpdir(), "qopanza-"));
  const write = (p: string, text: string) => {
    mkdirSync(path.dirname(path.join(dir, p)), { recursive: true });
    writeFileSync(path.join(dir, p), text);
  };
  write("api/refund.ts", "export const refund = 1;");
  write("lib/format.ts", "export const f = 1;");
  write(".env", "STRIPE=sk_live_x");
  write("certs/server.key", "secret");
  write("node_modules/x/index.js", "1");
  write("private/notes.ts", "ignored");
  write(".gitignore", "private/\nnode_modules/\n");
  return dir;
}

async function withFetch(answers: unknown[], run: (calls: { url: string; init: RequestInit }[]) => Promise<void>) {
  const calls: { url: string; init: RequestInit }[] = [];
  const original = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init: RequestInit) => {
    calls.push({ url: String(input), init });
    return new Response(JSON.stringify(answers.shift()), { status: 200 });
  }) as typeof fetch;
  try {
    await run(calls);
  } finally {
    globalThis.fetch = original;
  }
}

for (const git of [true, false]) {
  test(`collectCode never takes secrets, libraries or links out of the project (git: ${git})`, async () => {
    const dir = project();
    if (git) execFileSync("git", ["init", "-q", dir]);
    const outside = mkdtempSync(path.join(tmpdir(), "outside-"));
    writeFileSync(path.join(outside, "other.ts"), "not yours");
    symlinkSync(path.join(outside, "other.ts"), path.join(dir, "link.ts"));
    symlinkSync(path.join(dir, ".env"), path.join(dir, "config.ts"));
    const { files, skipped } = await collectCode(dir);
    const paths = files.map((f) => f.path);
    assert.deepEqual(paths, git ? ["api/refund.ts", "lib/format.ts"] : ["api/refund.ts", "lib/format.ts", "private/notes.ts"]);
    assert.equal(skipped, 0);
  });
}

test("reviewFolder sends the project to the hosted API, waits, and returns the risks", async () => {
  const review = { id: "rev", name: "shop", files: 2, left_out: [], summary: "", risks: [], closed: [] };
  await withFetch(
    [{ ...review, status: "queued" }, { ...review, status: "working" }, { ...review, status: "done", risks: [RISK] }],
    async (calls) => {
      const client = new QopanzaClient({ apiKey: "qsk_x" });
      const done = await client.engineer.reviewFolder(project(), { name: "shop", pollMs: 1 });
      assert.equal(calls[0].url, `${DEFAULT_BASE_URL}/v1/engineer/code-reviews`);
      const sent = JSON.parse(String(calls[0].init.body));
      assert.equal(sent.name, "shop");
      assert.ok(!JSON.stringify(sent).includes("sk_live"));
      assert.equal(done.status, "done");
      assert.equal(done.risks[0].fixInCode, false);
      assert.equal(done.risks[0].path, "api/refund.ts");
    },
  );
});

test("ask, risks and mayUse", async () => {
  await withFetch(
    [
      { reply: "On it.", jobs: [{ id: "j", title: "Review refunds", source: "you", schedule: "once", status: "active", result: "" }] },
      [RISK, { ...RISK, id: "r2", status: "fixed" }],
      { allowed: false, restricted: true, reason: "no" },
    ],
    async (calls) => {
      const { engineer } = new QopanzaClient({ apiKey: "qsk_x" });
      assert.equal((await engineer.ask("Is our refund flow safe?")).jobs[0].title, "Review refunds");
      assert.deepEqual((await engineer.risks()).map((r) => r.id), ["r1"]);
      assert.equal(await engineer.mayUse("sam@acme.com", "payroll"), false);
      assert.deepEqual(JSON.parse(String(calls[2].init.body)), { who: "sam@acme.com", resource: "payroll" });
    },
  );
});

test("an app is handed over, followed and measured", async () => {
  const detail = {
    id: "a1", app: "shop.acme.com", title: "t", status: "verifying", note: "", found: 1, proven: 0, report: "",
    events: [{ at: "2026-12-31T10:00:00Z", who: "sam@acme.com", what: "approved", text: "Approved the fix.", link: "" }],
    problems: [{
      title: "Anyone can read any order", severity: "high", where: "GET /orders/1", order: 1, why_this_order: "High.",
      state: "merged", note: "", proof: "", approved_by: "sam@acme.com", link: "https://github.com/x/pull/1",
    }],
  };
  const value = { resolved: 2, median_hours_to_fix: null, median_hours_waiting_for_you: 0.5, hours_saved: 14 };
  await withFetch([detail, [detail], detail, value], async (calls) => {
    const engineer = new QopanzaClient({ apiKey: "k" }).engineer;
    await engineer.assign("shop.acme.com", "Friday");
    assert.deepEqual(JSON.parse(String(calls[0].init.body)), { app: "shop.acme.com", instruction: "Friday" });
    assert.equal((await engineer.assignments())[0].status, "verifying");
    const a = await engineer.assignment("a1");
    assert.equal(a.problems[0].approvedBy, "sam@acme.com");
    assert.equal(a.events[0].who, "sam@acme.com");
    const v = await engineer.value();
    assert.equal(v.medianHoursToFix, null);
    assert.equal(v.hoursSaved, 14);
    assert.ok(calls[3].url.endsWith("/engineer/value?days=30"));
  });
});
