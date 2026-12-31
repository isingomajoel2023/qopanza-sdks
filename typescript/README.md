# qopanza (TypeScript / JavaScript)

TypeScript/JavaScript client for [Qopanza](https://qopanza.com), the AI
security engineer: have it review your code, run automated pentests from CI, secure your AI agents
(identity, policies, approvals), and encrypt and sign with post-quantum
algorithms. Works as plain
JavaScript too — the published package includes compiled `.js` and
`.d.ts` files, so TypeScript is optional for consumers.

Targets Node.js 18+ (uses the global `fetch`/`AbortController`, no HTTP
library dependency). Intended for server-side use — like the Python and
Java SDKs, it holds a secret API key, which doesn't belong in a browser.

The AI-agent helper (`QopanzaAgent`, below) signs with ML-DSA through
[`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum), the
package's one dependency. It is loaded only when an agent signs in, and needs
Node.js 20.19 or later.

## Install

```bash
npm install qopanza
```

## Your AI Security Engineer

It reads the project, works out what the business does, and looks for flaws a
scanner misses: a refund that can be repeated, a price taken from the browser,
one customer reading another's data.

```ts
import { QopanzaClient } from "qopanza";

const client = new QopanzaClient({ apiKey: process.env.QOPANZA_API_KEY }); // made by an admin

const review = await client.engineer.reviewFolder("."); // a few minutes
for (const risk of review.risks) console.log(risk.severity, risk.path, risk.line, risk.recommendation);
```

What git ignores and files that hold secrets (`.env`, keys) are never sent,
secrets in the rest are hidden from the AI, and Qopanza deletes the code when
the review ends. GitHub is not needed. Reviews come with the Startup plan and
its trial; a number is included each month.

Once it is hired in the dashboard, give it any other work:

```ts
const work = await client.engineer.assign("shop.acme.com"); // in charge of one app: find, fix, prove, report
await client.engineer.assignment(work.id); // each problem, who approved the fix, what proved it
await client.engineer.ask("Is our refund flow safe?");
await client.engineer.jobs();             // what came of it
await client.engineer.risks();            // open risks, most serious first
await client.engineer.fixRisk(risk.id);   // it opens a pull request; a person merges it

// Your app's own events, for it to watch; and restricted data, checked before it opens.
await client.engineer.sendEvents([{ action: "customers_exported", actor: "sam@acme.com" }]);
if (!(await client.engineer.mayUse("sam@acme.com", "payroll"))) throw new Error("Not allowed");
```

A key gives it work and reads what it finds. Hiring it, approving what it asks,
signing a pentest and accepting a risk need a person, in the dashboard.

## An AI agent: sign in, and ask before acting

Register the agent in the dashboard (**Access & agents → Agents**), then give
it its ID and private key as `QOPANZA_AGENT_ID` and `QOPANZA_AGENT_KEY`.

```ts
import { QopanzaAgent, NotAllowed } from "qopanza";

const agent = QopanzaAgent.fromEnv();

// Ask right before the action. True only for an allow; any error is false.
if (await agent.allowed("refund", "invoice:inv_123", { amount_minor: 75000, currency: "USD" })) {
  await issueRefund();
}

// Or wrap a tool, so the check can't be forgotten. A refusal throws NotAllowed.
const refund = agent.guard(
  "refund",
  {
    resource: (invoice: string, amount: number) => `invoice:${invoice}`,
    parameters: (invoice: string, amount: number) => ({ amount_minor: amount, currency: "USD" }),
  },
  async (invoice: string, amount: number) => issueRefund(invoice, amount),
);
```

It signs in with the agent's ML-DSA key (the key never leaves the process),
refreshes its short-lived credential before it expires, shares one sign-in
between concurrent calls, and fails closed.

**Approvals.** When a request needs a person, it shows up on the dashboard's
Approvals tab. Pass `{ wait: true }` and the call waits for their answer (up
to 15 minutes, or `{ wait: seconds }`), true only if they approved this exact
request:

```ts
if (await agent.allowed("refund", "invoice:inv_123", { amount_minor: 75000, currency: "USD" }, { wait: true })) {
  await issueRefund();
}
```

Waiting reads the approval's status, so it makes no decisions and opens no
second approval. `require` and `guard` take the same option. Without `wait`,
asking again with the same request is just as safe: it returns the same
pending approval, then an allow once it is approved. Either way an approval
lets exactly one request through.

**Check what it reads and sends.** `agent.inspectInbound(page, { source: "web" })`
looks for instructions hidden in content before the model reads it, and
`agent.inspectOutbound(reply)` finds secrets and personal data and gives a
`redacted` version. Both are pattern-based: they lower the risk, and
`allowed` stays the check that makes an action safe.

**Tied to where it runs.** Set `QOPANZA_ATTESTATION_PLATFORM` to
`github_actions`, `gitlab_ci` or `google_cloud` (or pass
`attestation: new GitHubActions()` and so on), and pass `signer` to sign with a
key held in a KMS or HSM.

## Pentest from CI

An admin proves ownership and signs the authorization (scope, a time
window of up to 30 days, request rate) once, in the dashboard. Under it,
an API key **created by an admin** can start assessments, so a pipeline
can test every deploy. A key can never sign, widen or revoke the
authorization.

```ts
import { QopanzaClient } from "qopanza";

const client = new QopanzaClient({ apiKey: process.env.QOPANZA_API_KEY });

const run = await client.startPentest("<project-id>");
const done = await client.waitForPentest(run.id, {
  onProgress: (r) => console.log(`${r.status}: ${r.requestsMade} requests, ${r.findings} findings`),
});
const report = await client.pentestReport(done.id); // signed, with every finding
if (done.critical + done.high > 0) process.exit(2);  // fail the build
```

Mobile apps: `await client.uploadAppBuild("<project-id>", bytes, "app.apk")`.

## Encrypt and sign

Make an API key in the dashboard, under [API Keys](https://qopanza.com/go/keys).

```ts
import { QopanzaClient } from "qopanza";

const client = new QopanzaClient({ apiKey: process.env.QOPANZA_API_KEY });

// Generate a KEM keypair
const key = await client.createKey("kem", "order-service-kem");

// Encrypt / decrypt
const enc = await client.encrypt(key.id, Buffer.from("hello quantum-safe world"));
const plaintext = await client.decrypt(enc);
console.log(Buffer.from(plaintext).toString("utf-8")); // "hello quantum-safe world"

// Signatures
const sigKey = await client.createKey("signature", "order-service-sig");
const message = Buffer.from("order-42-confirmed");
const signed = await client.sign(sigKey.id, message);
const valid = await client.verify(sigKey.id, message, signed.signature);

// AI security analysis
const report = await client.analyze({ algorithms_in_use: ["RSA-2048"], key_reuse_count: 3 });
for (const finding of report.findings) {
  console.log(finding.severity, finding.title);
}
```

Plain JavaScript (CommonJS) works identically after `npm run build`:

```js
const { QopanzaClient } = require("qopanza");
const client = new QopanzaClient({ apiKey: process.env.QOPANZA_API_KEY });
```

Errors from the API surface as `QopanzaApiError`, carrying
`statusCode` and `detail`:

```ts
import { QopanzaApiError } from "qopanza";

try {
  await client.getKey("does-not-exist");
} catch (err) {
  if (err instanceof QopanzaApiError) {
    console.error(err.statusCode, err.detail);
  }
}
```

See `examples/quickstart.ts` for a runnable script, and `src/client.test.ts`
for the test suite (`npm test`, no live server required — the HTTP layer
is faked at the `fetch` boundary).
