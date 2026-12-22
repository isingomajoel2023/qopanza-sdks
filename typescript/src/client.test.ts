import assert from "node:assert/strict";
import { test } from "node:test";

import { QopanzaApiError, QopanzaClient } from "./client";

test("QopanzaApiError carries status code and detail", () => {
  const err = new QopanzaApiError(404, "Key not found");
  assert.equal(err.statusCode, 404);
  assert.equal(err.detail, "Key not found");
  assert.match(err.message, /404/);
  assert.match(err.message, /Key not found/);
});

test("client strips a trailing slash from baseUrl", async () => {
  const calls: string[] = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    calls.push(String(input));
    return new Response(JSON.stringify({ id: "key-1" }), { status: 200 });
  }) as typeof fetch;

  try {
    const client = new QopanzaClient({ baseUrl: "http://localhost:8000/", apiKey: "test-key" });
    await client.getKey("key-1");
    assert.equal(calls[0], "http://localhost:8000/v1/keys/key-1");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("client raises QopanzaApiError on a non-2xx response", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () =>
    new Response(JSON.stringify({ detail: "Key not found" }), { status: 404 })) as typeof fetch;

  try {
    const client = new QopanzaClient({ apiKey: "test-key" });
    await assert.rejects(() => client.getKey("missing"), (err: unknown) => {
      assert.ok(err instanceof QopanzaApiError);
      assert.equal(err.statusCode, 404);
      assert.equal(err.detail, "Key not found");
      return true;
    });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("encrypt/decrypt round-trips through the wire format mapping", async () => {
  const originalFetch = globalThis.fetch;

  globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(_input);
    if (url.endsWith("/encrypt")) {
      const parsedBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return new Response(
        JSON.stringify({
          key_id: parsedBody.key_id,
          ciphertext_kem: "a2Vt",
          ciphertext_payload: "cGF5bG9hZA==",
          nonce: "bm9uY2U=",
          backend: "liboqs",
        }),
        { status: 200 },
      );
    }
    if (url.endsWith("/decrypt")) {
      const body = JSON.parse(String(init?.body));
      assert.equal(body.ciphertext_kem, "a2Vt");
      return new Response(JSON.stringify({ plaintext: Buffer.from("hello").toString("base64") }), { status: 200 });
    }
    throw new Error(`unexpected request to ${url}`);
  }) as typeof fetch;

  try {
    const client = new QopanzaClient({ apiKey: "test-key" });
    const enc = await client.encrypt("key-1", Buffer.from("hello"));
    assert.equal(enc.keyId, "key-1");
    assert.equal(enc.ciphertextKem, "a2Vt");

    const plaintext = await client.decrypt(enc);
    assert.equal(Buffer.from(plaintext).toString("utf-8"), "hello");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

// -- Pentest -----------------------------------------------------------------

function fakeFetch(handler: (url: string, init: RequestInit) => Response) {
  const calls: { url: string; method: string; key: string | null }[] = [];
  const original = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const headers = new Headers(init.headers);
    calls.push({ url: String(input), method: init.method ?? "GET", key: headers.get("X-API-Key") });
    return handler(String(input), init);
  }) as typeof fetch;
  return { calls, restore: () => (globalThis.fetch = original) };
}

const wireRun = (status: string, extra: Record<string, number> = {}) =>
  JSON.stringify({ id: "run-1", engagement_id: "proj-1", status, requests_made: 36, findings: 0, ...extra });

test("startPentest and waitForPentest poll until the run finishes", async () => {
  const states = ["running", "running", "completed"];
  const f = fakeFetch((url, init) =>
    init.method === "POST"
      ? new Response(wireRun("running"), { status: 201 })
      : new Response(wireRun(states.shift() ?? "completed", { medium: 3 }), { status: 200 }),
  );
  try {
    const client = new QopanzaClient({ baseUrl: "https://api.test", apiKey: "qz_test" });
    const started = await client.startPentest("proj-1");
    const seen: string[] = [];
    const done = await client.waitForPentest(started.id, { pollMs: 0, onProgress: (r) => seen.push(r.status) });
    assert.equal(done.status, "completed");
    assert.equal(done.medium, 3);
    assert.equal(done.requestsMade, 36);
    assert.deepEqual(seen, ["running", "running", "completed"]);
    assert.equal(f.calls[0].url, "https://api.test/v1/pentest/engagements/proj-1/runs");
    assert.equal(f.calls[0].key, "qz_test");
  } finally {
    f.restore();
  }
});

test("waitForPentest gives up at the timeout", async () => {
  const f = fakeFetch(() => new Response(wireRun("running"), { status: 200 }));
  try {
    const client = new QopanzaClient({ baseUrl: "https://api.test", apiKey: "k" });
    await assert.rejects(client.waitForPentest("run-1", { timeoutMs: 0, pollMs: 0 }), /still running/);
  } finally {
    f.restore();
  }
});

test("pentestReport generates the report only when there is none yet", async () => {
  const f = fakeFetch((url, init) =>
    init.method === "GET"
      ? new Response(JSON.stringify({ detail: "No report for this run yet." }), { status: 404 })
      : new Response(JSON.stringify({ id: "r", slug: "abc", target_host: "rymu.io", signature_valid: true,
          findings: [{ severity: "medium", title: "HSTS is not set", location: "https://rymu.io/" }] }), { status: 201 }),
  );
  try {
    const report = await new QopanzaClient({ baseUrl: "https://api.test", apiKey: "k" }).pentestReport("run-1");
    assert.equal(report.slug, "abc");
    assert.equal(report.signatureValid, true);
    assert.equal(report.findings[0].title, "HSTS is not set");
    assert.deepEqual(f.calls.map((c) => c.method), ["GET", "POST"]);
  } finally {
    f.restore();
  }
});

test("uploadAppBuild sends the file with the ownership confirmation", async () => {
  let form: FormData | undefined;
  const f = fakeFetch((url, init) => {
    form = init.body as FormData;
    return new Response(JSON.stringify({ run: JSON.parse(wireRun("completed")), platform: "android",
      app_id: "com.acme.shop", endpoints: ["https://api.acme.com/v1/orders"] }), { status: 201 });
  });
  try {
    const result = await new QopanzaClient({ baseUrl: "https://api.test", apiKey: "k" })
      .uploadAppBuild("proj-1", new Uint8Array([80, 75, 3, 4]), "app.apk");
    assert.equal(f.calls[0].url, "https://api.test/v1/pentest/engagements/proj-1/builds");
    assert.equal(form?.get("i_own_this_app"), "true");
    assert.equal((form?.get("file") as File).name, "app.apk");
    assert.equal(result.appId, "com.acme.shop");
    assert.equal(result.run.status, "completed");
  } finally {
    f.restore();
  }
});

test("a refused run surfaces the API's reason", async () => {
  const f = fakeFetch(() => new Response(JSON.stringify({ detail: "There is no current authorization. Authorize the test first." }), { status: 409 }));
  try {
    await assert.rejects(new QopanzaClient({ baseUrl: "https://api.test", apiKey: "k" }).startPentest("p"),
      (err: unknown) => err instanceof QopanzaApiError && err.statusCode === 409 && /no current authorization/.test(err.detail));
  } finally {
    f.restore();
  }
});
