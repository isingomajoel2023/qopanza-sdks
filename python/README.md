# qopanza (Python)

Python client for [Qopanza](https://qopanza.com), the AI security engineer:
have it review your code from a terminal or CI, run automated pentests, secure your AI agents (identity, policies,
approvals), and encrypt and sign with post-quantum algorithms (ML-KEM,
ML-DSA, SLH-DSA), plus the `qopanza` CLI. Python 3.9+, one runtime
dependency (`httpx`).

## Install

```bash
pip install qopanza
```

Optional extras:

```bash
pip install 'qopanza[zk]'    # zero-knowledge: local PQC, needs liboqs
pip install 'qopanza[agent]' # an AI agent signing in to Qopanza, needs liboqs
pip install 'qopanza[test]'  # to run the test suite
```

From a checkout of this repo instead:

```bash
cd sdks/python && pip install -e .
```

## Usage

### Your AI Security Engineer

It reads the project, works out what the business does, and looks for flaws a
scanner misses: a refund that can be repeated, a price taken from the browser,
one customer reading another's data.

```bash
export QOPANZA_API_KEY=qsk_...      # made by an admin, under API Keys
qopanza engineer review .           # a few minutes; exits 2 on a high or critical risk
qopanza engineer review . --changed-since origin/main    # only this branch's changes
```

What git ignores and files that hold secrets (`.env`, keys) are never sent,
secrets in the rest are hidden from the AI, and Qopanza deletes the code when
the review ends. GitHub is not needed. Reviews come with the Startup plan and
its trial; a number is included each month, so in CI run them on pull requests
rather than on every push (`qopanza scan` has no such limit).

Once it is hired in the dashboard, give it any other work:

```bash
qopanza engineer assign shop.acme.com   # in charge of one app: find, fix, prove, report
qopanza engineer assignment         # each problem, who approved the fix, what proved it
qopanza engineer value              # problems fixed, how long it took, hours saved
qopanza engineer ask "Is our refund flow safe?"
qopanza engineer jobs               # what came of it
qopanza engineer risks              # open risks (--fail-on high to gate a deploy)
qopanza engineer fix <risk-id>      # it opens a pull request; a person merges it
qopanza engineer fixed <risk-id>    # you fixed it yourself
qopanza engineer deployed --host app.example.com
qopanza engineer report             # attacks, risks, what it did, what needs you
```

The same from Python:

```python
with QopanzaClient(api_key=key) as client:
    review = client.engineer.review_folder(".")
    for risk in review["risks"]:
        print(risk["severity"], risk["path"], risk["line"], risk["recommendation"])

    client.engineer.ask("Who has access they don't need?")

    # Your app's own events, for it to watch; and restricted data, checked before it opens.
    client.engineer.send_events([{"action": "customers_exported", "actor": "sam@acme.com"}])
    if not client.engineer.may_use("sam@acme.com", "payroll"):
        raise PermissionError
```

A key gives it work and reads what it finds. Hiring it, approving what it asks,
signing a pentest and accepting a risk need a person, in the dashboard.

### Start from nothing

`signup` is the one call that works without credentials, and it adopts
the returned key onto the client so the next call is authenticated.

```python
from qopanza import QopanzaClient

with QopanzaClient() as client:
    account = client.signup("you@example.com", "a-real-password")
    print(account["api_key"])   # shown once — store it now

    enc = client.encrypt(plaintext=b"customer sensitive information")
    assert client.decrypt(**enc) == b"customer sensitive information"
```

The API key is returned rather than hidden inside the client on purpose:
it is issued once and cannot be retrieved again, so a version of this
that quietly kept it would lose it when the process exited.

### One-line encryption (no cryptography knowledge required)

With a key you already have. Don't create or manage keys at all — the
platform provisions a managed key for your account on first use and
reuses it.

```python
from qopanza import QopanzaClient

with QopanzaClient(api_key=api_key) as client:
    enc = client.encrypt(plaintext=b"customer sensitive information")
    data = client.decrypt(**enc)
    assert data == b"customer sensitive information"
```

### Zero-knowledge: keys that never leave your machine

Install with the `zk` extra (`pip install 'qopanza[zk]'`) and the
private key is generated locally and stays there. The platform holds the
public half, so it can inventory, version and police the key — and cannot
decrypt with it.

```python
from qopanza import QopanzaClient, zk

keypair = zk.generate_keypair()                        # local, never uploaded
envelope = zk.encrypt(keypair.public_key, b"secret")   # local
assert zk.decrypt(keypair.secret_key, envelope) == b"secret"

with QopanzaClient(api_key=api_key) as client:
    client.register_key(
        purpose="kem", algorithm=keypair.algorithm, public_key=keypair.public_key
    )
```

**There is no escrow.** Lose the private key and the data is unrecoverable
— that is the guarantee, not a gap. `/encrypt`, `/decrypt` and `/sign`
return 409 for these keys rather than quietly routing your plaintext
through the server. See `docs/zero-knowledge.md`.

### An AI agent: sign in, and ask before acting

Register the agent in the dashboard (**Access & agents → Agents**), then give
it its ID and private key as `QOPANZA_AGENT_ID` and `QOPANZA_AGENT_KEY`.
Install with the `agent` extra.

```python
from qopanza.agent import QopanzaAgent, NotAllowed

agent = QopanzaAgent.from_env()

# Ask right before the action. True only for an allow; any error is False.
if agent.allowed("refund", "invoice:inv_123", {"amount_minor": 75000, "currency": "USD"}):
    issue_refund()

# Or guard a tool, so the check can't be forgotten. A refusal raises NotAllowed.
@agent.guard("refund",
             resource=lambda invoice_id, amount_minor: f"invoice:{invoice_id}",
             parameters=lambda invoice_id, amount_minor: {"amount_minor": amount_minor, "currency": "USD"})
def refund(invoice_id: str, amount_minor: int) -> None: ...
```

It signs in with the agent's ML-DSA key (the key never leaves the process),
refreshes its short-lived credential before it expires, and fails closed.

**Check the setup first.** `qopanza agent check` reads `QOPANZA_AGENT_ID`
and `QOPANZA_AGENT_KEY`, says exactly what to fix if one is wrong (a key cut
off while copying is the usual one), and signs in once. The agent's page in
the dashboard then shows it as connected.

**Approvals.** When a request needs a person, it shows up on the dashboard's
Approvals tab. Pass `wait=True` and the call waits for their answer (up to
15 minutes, or `wait=<seconds>`), and is an allow only if they approved this
exact request:

```python
if agent.allowed("refund", "invoice:inv_123", {"amount_minor": 75000, "currency": "USD"}, wait=True):
    issue_refund()
```

Waiting reads the approval's status, so it makes no decisions and opens no
second approval. `guard(..., wait=True)` and `require(..., wait=True)` work
the same way. Without `wait`, asking again with the same request is just as
safe: it returns the same pending approval, then an allow once it is
approved. Either way an approval lets exactly one request through.

The first `import` builds liboqs once, which needs git, cmake and a C
compiler (`apt-get install git cmake build-essential`, or `brew install
cmake`).

**Check what it reads and sends.** `agent.inspect_inbound(page, source="web")`
looks for instructions hidden in content before the model reads it, and
`agent.inspect_outbound(reply)` finds secrets and personal data and gives a
`.redacted` version. Both are pattern-based: they lower the risk, and
`allowed` stays the check that makes an action safe.

**Tied to where it runs.** Set `QOPANZA_ATTESTATION_PLATFORM` to
`github_actions`, `gitlab_ci` or `google_cloud` and the helper fetches that
platform's identity token on every sign-in (or pass
`attestation=GitHubActions()` and so on).

`AsyncQopanzaAgent` is the same for asyncio code, and `signer=` takes a
function that signs with a key held elsewhere (a KMS or HSM).

### Full control

```python
from qopanza import QopanzaClient

with QopanzaClient(api_key=api_key) as client:
    # Generate a KEM keypair
    key = client.create_key(purpose="kem", label="order-service-kem")

    # Encrypt / decrypt
    enc = client.encrypt(key_id=key["id"], plaintext=b"hello quantum-safe world")
    plaintext = client.decrypt(**enc)
    assert plaintext == b"hello quantum-safe world"

    # Signatures
    sig_key = client.create_key(purpose="signature", label="order-service-sig")
    signed = client.sign(key_id=sig_key["id"], message=b"order-42-confirmed")
    assert client.verify(
        key_id=sig_key["id"], message=b"order-42-confirmed", signature=signed["signature"]
    )

    # AI security analysis
    report = client.analyze(
        context={"algorithms_in_use": ["RSA-2048"], "key_reuse_count": 3}
    )
    for finding in report["findings"]:
        print(finding["severity"], finding["title"])
```

See `examples/quickstart.py` for a runnable script.

### Pentest from CI

An admin proves ownership and signs the authorization (scope, time
window of up to 30 days, request rate) once, in the dashboard. Under it,
an API key **created by an admin** starts the assessment, so a pipeline
can test every deploy. A key can never sign, widen or revoke the
authorization.

```bash
export QOPANZA_API_KEY=qsk_...          # created by an admin, under API Keys
qopanza pentest list                   # project ids, and whether each is authorized
qopanza pentest run --project <id> --fail-on high
qopanza pentest report <run-id>        # the signed report, every finding, the share link
qopanza pentest upload app.apk --project <id>   # mobile: analyse the build
```

`run` waits for the assessment, printing progress, and exits `2` when a
finding is at or above `--fail-on` (`none` never fails the build), `1`
when the run could not finish. Or from Python:

```python
from qopanza import QopanzaClient

client = QopanzaClient(api_key="qsk_...")
run = client.start_pentest("<project-id>")
run = client.wait_for_pentest(run["id"])
report = client.pentest_report(run["id"])   # signed, with every finding
```

## `qopanza` command line

Installing the SDK also installs the `qopanza` CLI.

```bash
qopanza login                       # store credentials (chmod 600)
qopanza engineer review .           # the AI Security Engineer reviews this project
qopanza scan .                      # scan a directory
qopanza scan --tls api.example.com  # probe a live TLS endpoint
qopanza scan --repository https://github.com/org/repo
qopanza posture                     # quantum risk score + category breakdown
qopanza inventory                   # cryptographic inventory
qopanza key create --purpose hybrid_kem
qopanza key rotate <key-id>         # old versions still decrypt
qopanza audit --verify              # verify the audit hash chain
qopanza migrate --plan              # generate a migration plan
qopanza compliance                  # control checks (not an audit result)

qopanza zk keygen --out key.json    # generate locally; nothing is uploaded
qopanza zk register --key key.json  # send the PUBLIC half only
qopanza zk encrypt --key key.json --in secrets.txt --out sealed.json
qopanza zk decrypt --key key.json --in sealed.json
```

`qopanza zk keygen/encrypt/decrypt` make no network calls and need no API
key at all.

Add `--json` to any command for machine-readable output.

Credentials come from `~/.config/qopanza/config.json` or, taking
precedence, `QOPANZA_API_KEY` / `QOPANZA_BASE_URL` — so CI can inject them
without writing anything to disk.

### Which API it talks to

`https://api.qopanza.com`, unless you say otherwise. Nothing to
configure for normal use.

To point it somewhere else — a local backend, or a staging
deployment — either persist it:

```bash
qopanza login --base-url http://localhost:8000
```

or set it per-invocation, which wins over the saved value:

```bash
QOPANZA_BASE_URL=http://localhost:8000 qopanza posture
```

`qopanza login` prints the endpoint it will use, so you can see which
one is in effect without opening the config file.

> **Upgrading from 0.1.0?** That release defaulted to
> `http://localhost:8000` and wrote it into your config file on login,
> so every command failed with a connection error unless you were also
> running the backend. Upgrading alone will not clear the saved value —
> run `qopanza login --base-url https://api.qopanza.com` once, or delete
> `~/.config/qopanza/config.json` and log in again.

### Using it as a CI gate

```bash
qopanza scan . --fail-on high
```

Exit codes: `0` clean, `1` the scan could not run, `2` findings at or
above the threshold. `1` and `2` are deliberately distinct — a scan that
failed to run must never be read as a clean build. See
`integrations/README.md` for ready-made GitHub Actions and GitLab CI
configurations, and for advice on rolling the gate out without blocking
every PR on day one.
