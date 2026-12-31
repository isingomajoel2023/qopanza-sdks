"""qopanza — command-line interface for the Qopanza API.

    qopanza login                      store credentials
    qopanza engineer review .          have the AI Security Engineer review this project
    qopanza engineer ask "..."         give it a job, in your own words
    qopanza scan .                     scan a local directory
    qopanza scan --tls example.com     probe a live TLS endpoint
    qopanza posture                    quantum risk score
    qopanza inventory                  cryptographic inventory
    qopanza key create --purpose kem   create a key
    qopanza key rotate <id>            rotate a key
    qopanza audit                      recent audit entries
    qopanza audit --verify             verify the audit hash chain
    qopanza migrate --plan             generate a migration plan
    qopanza compliance                 compliance report
    qopanza threats                    behavioural anomalies (not threats — read the caveats)
    qopanza secret set NAME            store a versioned secret
    qopanza secret get NAME            reveal it
    qopanza cert ca --common-name X    create an internal ML-DSA-65 root CA
    qopanza cert issue --common-name Y issue a leaf from it
    qopanza zk keygen                  generate a keypair locally (never uploaded)
    qopanza zk encrypt --key k.json    encrypt on this machine only
    qopanza agent check                check an AI agent's settings and sign it in

Talks to https://api.qopanza.com. To reach a backend you run yourself,
`qopanza login --base-url http://localhost:8000`, or set
QOPANZA_BASE_URL for a single invocation.

Deliberately stdlib-only apart from the SDK's own httpx dependency: a
security tool that drags in a tree of transitive packages is a harder
sell to the teams most likely to care about supply chain.

Exit codes are chosen so this composes in CI: 0 success, 1 usage/API
error, 2 findings above the requested severity threshold (see
`qopanza scan --fail-on`).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import httpx

from qopanza.client import DEFAULT_BASE_URL, QopanzaAPIError, QopanzaClient
from qopanza.engineer import collect_code

CONFIG_PATH = Path(os.environ.get("QOPANZA_CONFIG", Path.home() / ".config" / "qopanza" / "config.json"))

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FINDINGS = 2

_SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


# ---- configuration ---------------------------------------------------------


def load_config() -> dict:
    """Environment always wins over the config file, so CI can inject
    credentials without writing them to disk."""
    config: dict = {}
    if CONFIG_PATH.exists():
        try:
            config = json.loads(CONFIG_PATH.read_text())
        except (OSError, json.JSONDecodeError):
            config = {}

    if os.environ.get("QOPANZA_API_KEY"):
        config["api_key"] = os.environ["QOPANZA_API_KEY"]
    if os.environ.get("QOPANZA_BASE_URL"):
        config["base_url"] = os.environ["QOPANZA_BASE_URL"]
    return config


def save_config(config: dict) -> None:
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(json.dumps(config, indent=2))
    # The file holds an API key — make it user-only, like an SSH key.
    try:
        CONFIG_PATH.chmod(0o600)
    except OSError:  # pragma: no cover — best effort on exotic filesystems
        pass


def resolve_base_url(config: dict) -> str:
    """Where to send requests.

    A saved config written by an older version pinned
    http://localhost:8000, because `login` used to persist the default
    it was given. Those files are still on disk, so the value is read
    back as-is and the error path (see `main`) names it — silently
    rewriting somebody's stored endpoint would be worse than telling
    them which one is being used.
    """
    return config.get("base_url") or DEFAULT_BASE_URL


def make_client(config: dict) -> QopanzaClient:
    if not config.get("api_key"):
        raise SystemExit("Not logged in. Run 'qopanza login' or set QOPANZA_API_KEY.")
    return QopanzaClient(base_url=resolve_base_url(config), api_key=config["api_key"])


# ---- output helpers --------------------------------------------------------


def emit(data, as_json: bool) -> None:
    if as_json:
        print(json.dumps(data, indent=2, default=str))


def severity_at_least(severity: str, threshold: str) -> bool:
    try:
        return _SEVERITY_ORDER.index(severity) >= _SEVERITY_ORDER.index(threshold)
    except ValueError:
        return False


# ---- commands --------------------------------------------------------------


def cmd_login(args) -> int:
    config = load_config()
    api_key = args.api_key or input("API key: ").strip()
    if not api_key:
        print("No API key provided.", file=sys.stderr)
        return EXIT_ERROR

    config["api_key"] = api_key
    # Only an explicit --base-url is persisted. Writing the default into
    # the file is what made the old localhost default so sticky: every
    # user who ever ran `login` had it frozen on disk, so changing the
    # default in a later release would not have reached them.
    if args.base_url:
        config["base_url"] = args.base_url
    save_config(config)
    print(f"Credentials saved to {CONFIG_PATH}")
    print(f"API endpoint: {resolve_base_url(config)}")
    return EXIT_OK


def cmd_scan(args) -> int:
    client = make_client(load_config())

    if args.tls:
        host, _, port = args.tls.partition(":")
        run = client.scan_tls(host=host, port=int(port) if port else 443)
    elif args.repository:
        run = client.scan_repository(repository_url=args.repository, branch=args.branch)
    else:
        path = Path(args.path)
        if not path.exists():
            print(f"No such path: {path}", file=sys.stderr)
            return EXIT_ERROR
        run = _scan_path(client, path)

    if args.json:
        emit(run, True)
    else:
        _print_scan(client, run)

    if run.get("status") == "failed":
        print(f"\nScan failed: {run.get('error')}", file=sys.stderr)
        return EXIT_ERROR

    if args.fail_on and getattr(args, "new_only", False):
        # Fail on risk this build added, compared with the previous scan of
        # the same target (Continuous Security Intelligence, Startup plan).
        result = client.gate(run["id"], args.fail_on)
        if not args.json:
            print(f"\n{result['message']}", file=sys.stderr if not result["passed"] else sys.stdout)
            for item in result.get("new", [])[:20]:
                print(f"  new: {item['algorithm']} ({item['severity']}) at {item['location']}", file=sys.stderr)
        return EXIT_OK if result["passed"] else EXIT_FINDINGS

    if args.fail_on:
        assets = client.list_scan_assets(run["id"])
        offending = [a for a in assets if severity_at_least(a["severity"], args.fail_on)]
        if offending:
            if not args.json:
                print(
                    f"\n{len(offending)} finding(s) at or above '{args.fail_on}' severity.",
                    file=sys.stderr,
                )
            return EXIT_FINDINGS

    return EXIT_OK


def _scan_path(client: QopanzaClient, path: Path) -> dict:
    """Concatenate scannable files and submit them.

    Sent as one payload with per-file markers rather than one request per
    file: a repository scan would otherwise be thousands of round trips.
    """
    if path.is_file():
        return client.scan_code(filename=str(path), content=path.read_text(errors="ignore"))

    chunks: list[str] = []
    scanned = 0
    for candidate in sorted(path.rglob("*")):
        if not candidate.is_file() or candidate.stat().st_size > 1_000_000:
            continue
        if any(part in {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build"}
               for part in candidate.parts):
            continue
        if candidate.suffix.lower() not in {
            ".py", ".js", ".ts", ".tsx", ".java", ".go", ".cs", ".rb", ".php", ".rs",
            ".c", ".cpp", ".h", ".yaml", ".yml", ".json", ".toml", ".conf", ".tf",
        }:
            continue
        try:
            chunks.append(f"# --- {candidate.relative_to(path)} ---\n{candidate.read_text(errors='ignore')}")
            scanned += 1
        except OSError:
            continue

    if not chunks:
        print("No scannable files found.", file=sys.stderr)
    return client.scan_code(filename=str(path), content="\n".join(chunks))


def _print_scan(client: QopanzaClient, run: dict) -> None:
    print(f"Scan {run['id'][:8]}  target={run['target']}  status={run['status']}")
    if run["status"] != "completed":
        return
    print(f"  assets found      {run['assets_found']}")
    print(f"  quantum vulnerable {run['quantum_vulnerable']}")
    print(f"  quantum safe       {run['quantum_safe']}")
    print(f"  risk score         {run['risk_score']}/100")

    assets = client.list_scan_assets(run["id"])
    flagged = [a for a in assets if a["quantum_status"] in ("vulnerable", "weak")]
    if flagged:
        print("\n  Findings:")
        for asset in flagged[:25]:
            where = asset["location"]
            if asset.get("line_number"):
                where += f":{asset['line_number']}"
            print(f"    [{asset['severity']:8s}] {asset['algorithm']:8s} {where}")
        if len(flagged) > 25:
            print(f"    ... and {len(flagged) - 25} more")


def cmd_posture(args) -> int:
    client = make_client(load_config())
    posture = client.security_posture()
    if args.json:
        emit(posture, True)
        return EXIT_OK

    print(f"Quantum Security Score: {posture['score']}/100  ({posture['quantum_risk']} risk)")
    print(f"  assets={posture['total_assets']}  vulnerable={posture['vulnerable_assets']}  "
          f"pqc={posture['pqc_assets']}")
    print("\n  By category:")
    for category, score in posture["category_scores"].items():
        print(f"    {category:16s} {score:3d}")
    if posture["recommended_actions"]:
        print("\n  Recommended actions:")
        for action in posture["recommended_actions"]:
            print(f"    - {action}")
    return EXIT_OK


def cmd_inventory(args) -> int:
    client = make_client(load_config())
    inventory = client.crypto_inventory()
    if args.json:
        emit(inventory, True)
        return EXIT_OK

    print("CRYPTO INVENTORY")
    print(f"  scans run          {inventory['scans_run']}")
    print(f"  assets discovered  {inventory['total_assets']}")
    print(f"  quantum vulnerable {inventory['quantum_vulnerable']}")
    print(f"  quantum safe       {inventory['quantum_safe']}")
    if inventory["by_algorithm"]:
        print("\n  By algorithm:")
        for row in inventory["by_algorithm"]:
            print(f"    {row['algorithm']:12s} {row['count']:5d}   {row['quantum_status']}")
    return EXIT_OK


def cmd_key(args) -> int:
    client = make_client(load_config())

    if args.key_command == "create":
        key = client.create_key(purpose=args.purpose, label=args.label)
        emit(key, args.json) or print(f"Created {key['purpose']} key {key['id']} ({key['algorithm']})")
        return EXIT_OK

    if args.key_command == "rotate":
        new_version = client.rotate_key(args.key_id)
        if args.json:
            emit(new_version, True)
        else:
            print(f"Rotated to v{new_version['version']} ({new_version['id']})")
            print("Previous versions remain able to decrypt existing data.")
        return EXIT_OK

    if args.key_command == "versions":
        versions = client.list_key_versions(args.key_id)
        if args.json:
            emit(versions, True)
        else:
            for version in versions:
                print(f"  v{version['version']}  {version['status']:11s} {version['id']}")
        return EXIT_OK

    return EXIT_ERROR


def cmd_threats(args) -> int:
    client = make_client(load_config())
    result = client.threat_detection(args.window_hours)

    if args.json:
        emit(result, True)
    else:
        print(f"Window: last {result['window_hours']}h  ({result['events_analyzed']} events, "
              f"baseline {result['baseline_events']})")
        if not result["sufficient_history"]:
            print("\n  INSUFFICIENT HISTORY — comparative detectors were skipped.")
        print()
        for signal in result["signals"]:
            print(f"  [{signal['severity']:8s} conf:{signal['confidence']:6s}] "
                  f"{signal['signal_id']} {signal['title']}")
            print(f"      {signal['detail']}")
            # Printed every time, never behind a flag: a signal without its
            # innocent reading beside it gets read as an accusation.
            print(f"      Likely benign: {signal['benign_explanation']}")
            print(f"      Suggested:     {signal['recommendation']}\n")
        if not result["signals"]:
            print("  No signals.\n")
        print(f"  {result['summary']}\n")
        print(f"  {result['coverage_note']}")

    # Exit 2 on a high/critical signal so CI can gate on it — but only on
    # severity, never on the AI narrative, which is advisory prose.
    serious = [s for s in result["signals"] if s["severity"] in ("high", "critical")]
    return EXIT_FINDINGS if serious else EXIT_OK


def cmd_secret(args) -> int:
    client = make_client(load_config())

    if args.secret_command == "set":
        value = Path(args.file).read_bytes() if args.file else sys.stdin.buffer.read()
        if not value:
            raise SystemExit("Refusing to store an empty value.")
        record = client.put_secret(args.name, value, args.description)
        emit(record, args.json) or print(f"Stored {args.name} v{record['version']}")
        return EXIT_OK

    if args.secret_command == "get":
        value = client.reveal_secret(args.name, args.version)
        if args.out:
            Path(args.out).write_bytes(value)
            print(f"Wrote {args.name} -> {args.out}", file=sys.stderr)
        else:
            # Raw bytes to stdout with no trailing newline, so
            # `export TOKEN=$(qopanza secret get ...)` gets the value and not
            # the value plus whitespace.
            sys.stdout.buffer.write(value)
        return EXIT_OK

    if args.secret_command == "list":
        secrets = client.list_secrets()
        if args.json:
            emit(secrets, True)
        elif not secrets:
            print("No secrets stored.")
        else:
            for secret in secrets:
                reads = f"{secret['access_count']} read(s)"
                print(f"  {secret['name']:40s} v{secret['version']:<4d} {secret['status']:10s} {reads}")
        return EXIT_OK

    if args.secret_command == "versions":
        versions = client.list_secret_versions(args.name)
        if args.json:
            emit(versions, True)
        else:
            for version in versions:
                print(f"  v{version['version']:<4d} {version['status']:11s} {version['created_at']}")
        return EXIT_OK

    if args.secret_command == "rollback":
        record = client.rollback_secret(args.name, args.version)
        emit(record, args.json) or print(
            f"Restored {args.name} v{args.version} as v{record['version']}"
        )
        return EXIT_OK

    if args.secret_command == "destroy":
        result = client.destroy_secret(args.name)
        emit(result, args.json) or print(
            f"Destroyed {result['versions_destroyed']} version(s) of {args.name}. {result['detail']}"
        )
        return EXIT_OK

    return EXIT_ERROR


def cmd_cert(args) -> int:
    client = make_client(load_config())

    if args.cert_command == "ca":
        certificate = client.create_certificate_authority(
            args.common_name, args.organization, args.valid_days
        )
        if args.json:
            emit(certificate, True)
        else:
            print(f"Created CA {certificate['common_name']} ({certificate['algorithm']})")
            print(f"  serial {certificate['serial_number']}, expires {certificate['not_after']}")
            print(f"\n{certificate['trust_note']}\n")
        _write_pair(args, certificate)
        return EXIT_OK

    if args.cert_command == "issue":
        certificate = client.issue_certificate(
            args.common_name, args.dns, args.organization, args.valid_days
        )
        if args.json:
            emit(certificate, True)
        else:
            print(f"Issued {certificate['common_name']} until {certificate['not_after']}")
            print(f"\n{certificate['trust_note']}\n")
        _write_pair(args, certificate)
        return EXIT_OK

    if args.cert_command == "list":
        certificates = client.list_certificates()
        if args.json:
            emit(certificates, True)
        elif not certificates:
            print("No certificates. Create a CA first: qopanza cert ca --common-name '<name>'")
        else:
            for certificate in certificates:
                print(
                    f"  {certificate['kind']:5s} {certificate['common_name']:35s} "
                    f"{certificate['status']:8s} expires {certificate['not_after'][:10]}"
                )
        return EXIT_OK

    if args.cert_command == "verify":
        result = client.verify_certificate(args.certificate_id)
        if args.json:
            emit(result, True)
        else:
            print(f"  signature valid: {result['signature_valid']}")
            print(f"  expired:         {result['expired']}")
            print(f"  revoked:         {result['revoked']}")
            print(f"\n{result['checked']}")
        # A certificate that fails any of the three is a finding, not a
        # successful check — CI needs to be able to tell.
        broken = (not result["signature_valid"]) or result["expired"] or result["revoked"]
        return EXIT_FINDINGS if broken else EXIT_OK

    if args.cert_command == "revoke":
        certificate = client.revoke_certificate(args.certificate_id, args.reason)
        emit(certificate, args.json) or print(
            f"Revoked {certificate['common_name']} ({args.reason}).\n"
            "Note: this platform records the revocation but publishes no CRL or OCSP, "
            "so rotate the affected service's certificate as well."
        )
        return EXIT_OK

    return EXIT_ERROR


def _write_pair(args, certificate: dict) -> None:
    """Save cert and key if asked. The private key is in the response once
    and never again, so losing it means reissuing."""
    if getattr(args, "cert_out", None):
        Path(args.cert_out).write_text(certificate["certificate_pem"])
        print(f"  certificate -> {args.cert_out}", file=sys.stderr)
    if getattr(args, "key_out", None) and certificate.get("private_key_pem"):
        target = Path(args.key_out)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(certificate["private_key_pem"])
        print(f"  private key -> {target} (mode 0600)", file=sys.stderr)


def cmd_zk(args) -> int:
    """Zero-knowledge commands. Everything except `register` runs entirely
    locally — no network call, no credentials needed — which is the whole
    point: the private key must never reach anything but this machine."""
    from qopanza import zk

    if args.zk_command == "keygen":
        keypair = zk.generate_keypair(args.algorithm)
        path = zk.save_keypair(keypair, args.out)
        if args.json:
            emit({"algorithm": keypair.algorithm, "public_key": keypair.public_b64(), "path": str(path)}, True)
        else:
            print(f"Generated {keypair.algorithm} keypair -> {path} (mode 0600)")
            print("")
            print("  There is no escrow. Back this file up somewhere you control.")
            print("  If you lose it, data encrypted to this key is unrecoverable.")
            print("")
            print(f"  Register the public half:  qopanza zk register --key {path}")
        return EXIT_OK

    if args.zk_command == "register":
        keypair = zk.load_keypair(args.key)
        client = make_client(load_config())
        purpose = "signature" if keypair.algorithm == zk.SIG_ALGORITHM else "kem"
        registered = client.register_key(
            purpose=purpose,
            algorithm=keypair.algorithm,
            public_key=keypair.public_key,
            label=args.label,
            rotated_from_id=args.rotated_from,
        )
        if args.json:
            emit(registered, True)
        else:
            print(f"Registered public key {registered['id']} ({registered['algorithm']}, v{registered.get('version', 1)})")
            print("The platform holds the public half only and cannot decrypt or sign with it.")
        return EXIT_OK

    if args.zk_command == "encrypt":
        keypair = zk.load_keypair(args.key)
        data = Path(args.infile).read_bytes() if args.infile else sys.stdin.buffer.read()
        envelope = zk.encrypt(keypair.public_key, data)
        if args.out:
            Path(args.out).write_text(envelope.to_json() + "\n")
            print(f"Encrypted {len(data)} bytes -> {args.out}", file=sys.stderr)
        else:
            print(envelope.to_json())
        return EXIT_OK

    if args.zk_command == "decrypt":
        keypair = zk.load_keypair(args.key)
        text = Path(args.infile).read_text() if args.infile else sys.stdin.read()
        plaintext = zk.decrypt(keypair.secret_key, zk.ZkEnvelope.from_json(text))
        if args.out:
            Path(args.out).write_bytes(plaintext)
            print(f"Decrypted -> {args.out}", file=sys.stderr)
        else:
            sys.stdout.buffer.write(plaintext)
        return EXIT_OK

    return EXIT_ERROR


# ML-DSA-65 private keys are always this long (FIPS 204).
_AGENT_KEY_BYTES = 4032


def cmd_agent(args) -> int:
    """`qopanza agent check`: everything an agent needs, checked in order,
    each failure saying exactly what to fix. Signs in for real; makes no
    decision and records nothing but the sign-in itself."""
    import base64
    import binascii

    def ok(text: str) -> None:
        print(f"  [ok] {text}")

    def bad(text: str, fix: str) -> int:
        print(f"  [!!] {text}")
        for line in fix.splitlines():
            print(f"       {line}")
        return EXIT_ERROR

    print("Checking this AI agent's connection to Qopanza\n")
    identity_id = os.environ.get("QOPANZA_AGENT_ID", "").strip()
    raw_key = os.environ.get("QOPANZA_AGENT_KEY", "").strip()
    base_url = os.environ.get("QOPANZA_BASE_URL", DEFAULT_BASE_URL)
    if not identity_id:
        return bad("QOPANZA_AGENT_ID is not set.",
                   "Copy the agent's ID from Access & agents -> Agents (the Copy ID link next to its name).")
    ok(f"QOPANZA_AGENT_ID is set ({identity_id})")
    if not raw_key:
        return bad("QOPANZA_AGENT_KEY is not set.",
                   "It is the private key shown once when you registered the agent.\n"
                   "Lost it? Register the agent again (and revoke the old one): Qopanza never keeps it.")
    try:
        key = base64.b64decode(raw_key, validate=True)
    except (binascii.Error, ValueError):
        return bad("QOPANZA_AGENT_KEY is not valid base64.",
                   "Copy the whole key again, with nothing added or cut. Quotes around it are fine in a .env file.")
    if len(key) != _AGENT_KEY_BYTES:
        return bad(f"QOPANZA_AGENT_KEY is {len(key)} bytes; an ML-DSA-65 private key is {_AGENT_KEY_BYTES}.",
                   "It was probably cut off while copying. Use the Copy button next to the key.")
    ok("QOPANZA_AGENT_KEY is a complete ML-DSA-65 private key")

    from qopanza import agent as agent_module

    try:
        signer = agent_module._liboqs_signer(key)
        signer(b"qopanza agent check")
    except agent_module.AgentConfigError as exc:
        return bad("The ML-DSA library (liboqs) is not available.", str(exc))
    except Exception as exc:  # noqa: BLE001 - any failure here is the native library's
        return bad("ML-DSA signing failed on this machine.", f"{type(exc).__name__}: {exc}")
    ok("ML-DSA signing works on this machine")

    try:
        qa = agent_module.QopanzaAgent.from_env(signer=signer)
    except agent_module.AgentConfigError as exc:
        return bad("The agent's settings are incomplete.", str(exc))
    try:
        qa.credential()
    except QopanzaAPIError as exc:
        return bad(f"Qopanza refused the sign-in ({exc.status_code}).", str(exc))
    except httpx.HTTPError as exc:
        return bad(f"Could not reach {base_url}.",
                   f"{exc}\nCheck QOPANZA_BASE_URL and that this machine can reach it over HTTPS.")
    finally:
        qa.close()
    minutes = max(1, int((qa._expires_at - time.time()) / 60))
    ok(f"Signed in to {base_url} (credential valid for {minutes} min, renewed automatically)")
    print("\nAll set. The dashboard now shows when this agent last signed in.")
    print("In your code, ask right before each action:  agent.allowed(action, resource, parameters)")
    return EXIT_OK


def cmd_audit(args) -> int:
    client = make_client(load_config())

    if args.verify:
        result = client.verify_audit_chain()
        if args.json:
            emit(result, True)
        else:
            status = "INTACT" if result["intact"] else "BROKEN"
            print(f"Audit chain: {status}")
            print(f"  checked   {result['entries_checked']}")
            print(f"  verified  {result['entries_verified']}")
            if result["entries_unchained"]:
                print(f"  unchained {result['entries_unchained']} (predate hash chaining)")
            if result["broken_entry_ids"]:
                print(f"  BROKEN    {len(result['broken_entry_ids'])} entries")
        return EXIT_OK if result["intact"] else EXIT_FINDINGS

    entries = client.list_audit_log(limit=args.limit)
    if args.json:
        emit(entries, True)
    else:
        for entry in entries:
            print(f"  {entry['created_at'][:19]}  {entry['action']:24s} {entry.get('detail') or ''}")
    return EXIT_OK


def cmd_migrate(args) -> int:
    client = make_client(load_config())

    if args.plan:
        plan = client.create_migration_plan(name=args.name)
        if args.json:
            emit(plan, True)
            return EXIT_OK
        print(f"Migration plan {plan['id'][:8]}  '{plan['name']}'")
        print(f"  total items      {plan['total_items']}")
        print(f"  automatable      {plan['automatable_items']}  (platform can do these)")
        print(f"  manual           {plan['manual_items']}  (need your infrastructure changes)")
        print(f"  baseline risk    {plan['baseline_risk_score']}/100")

        items = client.list_migration_plan_items(plan["id"])
        if items:
            print("\n  Plan:")
            for item in items[:25]:
                tag = "auto  " if item["automatable"] else "manual"
                print(f"    [{tag}] {item['current_algorithm']:9s} -> {item['target_algorithm']}")
                print(f"             {item['location']}")
        return EXIT_OK

    progress = client.migration_progress()
    if args.json:
        emit(progress, True)
    else:
        print(f"Migration progress: {progress['completed_items']}/{progress['total_items']} "
              f"({progress['percent_complete']}%) across {progress['plans']} plan(s)")
    return EXIT_OK


_RUN_SEVERITIES = ("critical", "high", "medium", "low", "info")


def _project_id(args) -> str:
    project = args.project or os.environ.get("QOPANZA_PENTEST_PROJECT")
    if not project:
        raise SystemExit("Give the project: --project <id>, or set QOPANZA_PENTEST_PROJECT. "
                         "'qopanza pentest list' shows your projects.")
    return project


def _counts(run: dict) -> str:
    return ", ".join(f"{run.get(s, 0)} {s}" for s in _RUN_SEVERITIES)


def _gate(run: dict, fail_on: str) -> int:
    """EXIT_FINDINGS when the run found anything at or above `fail_on`, so CI can fail the build."""
    if fail_on == "none":
        return EXIT_OK
    hits = sum(run.get(s, 0) for s in _RUN_SEVERITIES if severity_at_least(s, fail_on))
    return EXIT_FINDINGS if hits else EXIT_OK


def cmd_pentest(args) -> int:
    client = make_client(load_config())

    if args.pentest_command == "list":
        projects = client.list_pentest_projects()
        if args.json:
            emit(projects, True)
            return EXIT_OK
        if not projects:
            print("No pentest projects yet. Create one in the dashboard: Pentest > New project.")
        for p in projects:
            auth = p.get("authorization") or {}
            window = f"authorized until {auth['window_end'][:16]}" if auth.get("window_end") else "not authorized"
            print(f"  {p['id']}  {p['primary_host']:30s} {p['target_kind']:7s} {p['status']:10s} {window}")
        return EXIT_OK

    if args.pentest_command == "report":
        report = client.pentest_report(args.run_id)
        if args.json:
            emit(report, True)
            return EXIT_OK
        print(f"Report for {report['target_host']} ({report['environment']}), "
              f"signature {'valid' if report['signature_valid'] else 'DOES NOT VERIFY'}")
        print(f"  {_counts(report)}")
        for f in report.get("findings", []):
            print(f"  [{f.get('severity', '?'):8s}] {f.get('title')}\n             {f.get('location')}")
        # The website is the API's host without "api." (api.qopanza.com -> qopanza.com).
        site = client.base_url.replace("://api.", "://", 1)
        print(f"  Public summary to share: {site}/pentest/report/{report['slug']}")
        return EXIT_OK

    if args.pentest_command == "upload":
        result = client.upload_app_build(_project_id(args), args.file)
        run = result["run"]
        if args.json:
            emit(result, True)
        else:
            print(f"Analysed {result['platform']} {result['app_id']} {result.get('version') or ''}".rstrip())
            print(f"  run {run['id']}: {_counts(run)}")
            if result.get("endpoints"):
                print(f"  {len(result['endpoints'])} API endpoint(s) found; the next backend run tests them")
        return _gate(run, args.fail_on)

    # run
    project = _project_id(args)
    run = client.start_pentest(project)
    if not args.json:
        print(f"Started run {run['id']} on project {project}")
    if args.no_wait:
        if args.json:
            emit(run, True)
        return EXIT_OK

    last = {"n": -1}

    def progress(r: dict) -> None:
        if not args.json and r["requests_made"] != last["n"]:
            last["n"] = r["requests_made"]
            print(f"  {r['status']:9s} {r['requests_made']} requests sent, {r['findings']} finding(s)", flush=True)

    run = client.wait_for_pentest(run["id"], timeout=args.timeout, on_progress=progress)
    if args.json:
        emit(run, True)
    else:
        print(f"Run {run['status']}: {_counts(run)}")
        if run["status"] == "completed":
            print(f"  Signed report: qopanza pentest report {run['id']}")
    if run["status"] != "completed":
        return EXIT_ERROR
    return _gate(run, args.fail_on)


# ---- the AI Security Engineer ----------------------------------------------


def _site(client: QopanzaClient) -> str:
    # The website is the API's host without "api." (api.qopanza.com -> qopanza.com).
    return client.base_url.replace("://api.", "://", 1)


def _project_name(folder: Path) -> str:
    """owner/repo from git, so every machine and CI use the same name; else the folder's."""
    try:
        url = subprocess.run(["git", "-C", str(folder), "remote", "get-url", "origin"], capture_output=True,
                             text=True, check=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return folder.name
    parts = re.split(r"[/:]", url.removesuffix(".git").rstrip("/"))
    return "/".join(parts[-2:]) if len(parts) >= 2 else folder.name


def _print_risks(risks: list) -> None:
    for r in risks:
        where = f"{r['path']}:{r['line']}" if r["path"] else (r["app"] or "")
        print(f"\n[{r['severity'].upper()}] {r['title']}")
        if where:
            print(f"  {where}")
        print(f"  Why it matters: {r['why']}")
        print(f"  What to change: {r['recommendation']}")
        if r["link"]:
            print(f"  Pull request waiting: {r['link']}")
        print(f"  risk id: {r['id']}")


def _risk_gate(risks: list, fail_on: str) -> int:
    if fail_on != "none" and any(severity_at_least(r["severity"], fail_on) for r in risks):
        return EXIT_FINDINGS
    return EXIT_OK


def cmd_engineer(args) -> int:
    client = make_client(load_config())
    engineer, what = client.engineer, args.engineer_command

    if what == "review":
        folder = Path(args.path).resolve()
        try:
            files, skipped = collect_code(folder, changed_since=args.changed_since)
        except ValueError as exc:
            print(exc, file=sys.stderr)
            return EXIT_ERROR
        if not files:
            print("Nothing to review: no code" + (" changed." if args.changed_since else " there."))
            return EXIT_OK
        review = engineer.review_code(files, name=args.name or _project_name(folder), question=args.question)
        if not args.json:
            print(f"Sent {len(files)} file(s) of {review['name']} to be reviewed (secrets and ignored files stay here).")
            if skipped:
                print(f"  {skipped} more did not fit. Review the rest folder by folder.")
        if args.no_wait:
            if args.json:
                emit(review, True)
            else:
                print(f"  Result: qopanza engineer result {review['id']}")
            return EXIT_OK
        if not args.json:
            print("  This takes a few minutes.", flush=True)
        try:
            review = engineer.wait_for_review(review["id"], timeout=args.timeout)
        except TimeoutError as exc:
            print(f"{exc}. Result: qopanza engineer result {review['id']}", file=sys.stderr)
            return EXIT_ERROR
        return _print_review(review, args)

    if what == "result":
        return _print_review(engineer.get_review(args.review_id), args)

    if what == "ask":
        said = engineer.ask(" ".join(args.text))
        if args.json:
            emit(said, True)
            return EXIT_OK
        print(said["reply"])
        for job in said["jobs"]:
            print(f"  on its list: {job['title']} ({job['schedule']})")
        if said["jobs"]:
            print("  See what comes of it: qopanza engineer jobs")
        return EXIT_OK

    if what == "jobs":
        jobs = engineer.jobs()
        if args.json:
            emit(jobs, True)
            return EXIT_OK
        for job in (j for j in jobs if j["source"] == "you"):
            print(f"{job['title']}: {job['status']}")
            if job["result"]:
                print("  " + job["result"].replace("\n", "\n  "))
        standing = [j["title"] for j in jobs if j["source"] == "duty" and j["status"] == "active"]
        print(f"By itself: {', '.join(standing) or 'nothing'}.")
        return EXIT_OK

    if what == "assign":
        a = engineer.assign(args.app, args.instruction)
        emit(a, True) if args.json else print(f"It's on it, and comes back only for your yes.\n"
                                              f"  How far it is: qopanza engineer assignment {a['id']}")
        return EXIT_OK

    if what == "assignment":
        rows = [] if args.assignment_id else engineer.assignments()
        if not args.assignment_id and not rows:
            emit(rows, True) if args.json else print("No assignments yet.")
            return EXIT_OK
        a = engineer.assignment(args.assignment_id or rows[0]["id"])
        if args.json:
            emit(a, True)
            return EXIT_OK
        print(f"{a['title']}: {a['status']}, {a['proven']} of {a['found']} proven fixed")
        if a["note"]:
            print(f"  {a['note']}")
        for p in a["problems"]:
            print(f"  {p['order']}. [{p['severity'].upper()}] {p['title']}: {p['state']}")
            print(f"     {p['proof'] or p['note'] or p['why_this_order']}")
        return EXIT_OK

    if what == "value":
        v = engineer.value(args.days)
        if args.json:
            emit(v, True)
            return EXIT_OK
        took = v["median_hours_to_fix"]
        print(f"Last {args.days} days: {v['resolved']} problems proven fixed"
              + ("" if took is None else f", typically {max(1, round(took * 60))} min from found to proven" if took < 1
                 else f", typically {took:.1f} h from found to proven") + ".")
        print(f"About {v['hours_saved']:g} hours saved. An estimate, from the hours set in the dashboard.")
        return EXIT_OK

    if what == "risks":
        risks = engineer.risks()
        if args.json:
            emit(risks, True)
        elif not risks:
            print("No open risks.")
        else:
            _print_risks(risks)
        return _risk_gate(risks, args.fail_on)

    if what == "fix":
        job = engineer.fix_risk(args.risk_id)
        emit(job, True) if args.json else print("It is writing the fix. A pull request opens in a few minutes, "
                                                "for you to look at.")
        return EXIT_OK

    if what == "fixed":
        risk = engineer.mark_fixed(args.risk_id)
        emit(risk, True) if args.json else print(f"Marked as fixed: {risk['title']}")
        return EXIT_OK

    if what == "deployed":
        done = engineer.deployed(args.host)
        if args.json:
            emit(done, True)
            return EXIT_OK
        hosts = [p["host"] for p in engineer.status()["projects"] if p["id"] in done["queued"]]
        print(f"It will test: {', '.join(hosts)}" if hosts else "It does not cover that app, so nothing was started.")
        return EXIT_OK

    if what == "report":
        report = engineer.report(args.hours)
        emit(report, True) if args.json else print(report["text"])
        return EXIT_OK

    if what == "incidents":
        rows = engineer.incidents(args.state)
        if args.json:
            emit(rows, True)
            return EXIT_OK
        for i in rows:
            print(f"#{i['number']} [{i['severity'].upper()}] {i['title']} ({i['phase']}), {i['detected_at'][:16]} UTC")
        if not rows:
            print("No incidents.")
        return EXIT_OK

    # status
    state = engineer.status()
    if args.json:
        emit(state, True)
        return EXIT_OK
    if not state["hired"]:
        print("Not hired yet. 'qopanza engineer review .' works without that." if state["eligible"] else
              f"The AI Security Engineer comes with Startup. Start the free trial: {_site(client)}/go/billing")
        if state["eligible"]:
            print(f"Hire it to watch, test and fix by itself: {_site(client)}/go/engineer")
        return EXIT_OK
    print(f"{'At work' if state['status'] == 'active' else 'Paused'}, looking after "
          f"{', '.join(p['host'] for p in state['projects'] if p['covered']) or 'no apps yet'}.")
    for item in engineer.waiting_for_you():
        print(f"  needs your yes: {item['title']}")
    if state["waiting"]:
        print(f"  Answer in the dashboard: {_site(client)}/go/engineer")
    return EXIT_OK


def _print_review(review: dict, args) -> int:
    if args.json:
        emit(review, True)
    elif review["status"] in ("queued", "working"):
        print("Still reviewing. Ask again in a minute.")
    else:
        print(f"\n{review['summary']}")
        for title in review["closed"]:
            print(f"  fixed since last time: {title}")
        _print_risks(review["risks"])
    if review["status"] == "failed":
        return EXIT_ERROR
    return _risk_gate(review["risks"], args.fail_on)


def cmd_compliance(args) -> int:
    client = make_client(load_config())
    report = client.compliance_report()
    if args.json:
        emit(report, True)
        return EXIT_OK

    print("COMPLIANCE")
    for framework in report["frameworks"]:
        print(f"\n  {framework['framework']}")
        print(f"    {framework['score']}%  ({framework['checks_passed']}/{framework['checks_total']} checks)")
        for check in framework["checks"]:
            mark = "PASS" if check["status"] == "passed" else "FAIL"
            print(f"      [{mark}] {check['control_id']:8s} {check['title']}")
            if check["status"] != "passed" and check.get("remediation"):
                print(f"             -> {check['remediation']}")
    print(f"\n  {report['disclaimer']}")
    return EXIT_OK


# ---- argument parsing ------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="qopanza", description="Qopanza API command line")
    parser.add_argument("--json", action="store_true", help="Emit raw JSON instead of a table")
    sub = parser.add_subparsers(dest="command", required=True)

    p_login = sub.add_parser("login", help="Store API credentials")
    p_login.add_argument("--api-key")
    p_login.add_argument("--base-url")
    p_login.set_defaults(func=cmd_login)

    p_scan = sub.add_parser("scan", help="Scan code, a TLS endpoint, or a repository")
    p_scan.add_argument("path", nargs="?", default=".", help="Path to scan (default: .)")
    p_scan.add_argument("--tls", metavar="HOST[:PORT]", help="Probe a live TLS endpoint instead")
    p_scan.add_argument("--repository", metavar="URL", help="Clone and scan a Git repository")
    p_scan.add_argument("--branch")
    p_scan.add_argument(
        "--fail-on",
        choices=_SEVERITY_ORDER,
        help="Exit 2 if any finding is at or above this severity (for CI gating)",
    )
    p_scan.add_argument(
        "--new-only",
        action="store_true",
        help="With --fail-on: fail only on risk this scan added since the previous scan of the same target "
        "(Startup plan). The first scan of a target is the baseline and passes.",
    )
    p_scan.set_defaults(func=cmd_scan)

    sub.add_parser("posture", help="Quantum risk score").set_defaults(func=cmd_posture)
    sub.add_parser("inventory", help="Cryptographic inventory").set_defaults(func=cmd_inventory)

    p_key = sub.add_parser("key", help="Key operations")
    key_sub = p_key.add_subparsers(dest="key_command", required=True)
    p_key_create = key_sub.add_parser("create")
    p_key_create.add_argument("--purpose", default="kem", choices=["kem", "signature", "hybrid_kem"])
    p_key_create.add_argument("--label")
    p_key_rotate = key_sub.add_parser("rotate")
    p_key_rotate.add_argument("key_id")
    p_key_versions = key_sub.add_parser("versions")
    p_key_versions.add_argument("key_id")
    p_key.set_defaults(func=cmd_key)

    p_audit = sub.add_parser("audit", help="Audit log")
    p_audit.add_argument("--verify", action="store_true", help="Verify the tamper-evident hash chain")
    p_audit.add_argument("--limit", type=int, default=20)
    p_audit.set_defaults(func=cmd_audit)

    p_migrate = sub.add_parser("migrate", help="Migration planning")
    p_migrate.add_argument("--plan", action="store_true", help="Generate a new plan")
    p_migrate.add_argument("--name", default="Quantum-safe migration")
    p_migrate.set_defaults(func=cmd_migrate)

    sub.add_parser("compliance", help="Compliance report").set_defaults(func=cmd_compliance)

    p_agent = sub.add_parser("agent", help="An AI agent signing in to Qopanza")
    agent_sub = p_agent.add_subparsers(dest="agent_command", required=True)
    agent_sub.add_parser(
        "check", help="Check QOPANZA_AGENT_ID / QOPANZA_AGENT_KEY and sign in once (decides nothing)"
    )
    p_agent.set_defaults(func=cmd_agent)

    p_threats = sub.add_parser(
        "threats", help="Behavioural anomalies in this account's audit history"
    )
    p_threats.add_argument("--window-hours", dest="window_hours", type=int, default=24)
    p_threats.set_defaults(func=cmd_threats)

    p_secret = sub.add_parser("secret", help="Versioned secrets, sealed with post-quantum keys")
    secret_sub = p_secret.add_subparsers(dest="secret_command", required=True)

    p_secret_set = secret_sub.add_parser("set", help="Store a new version (stdin, or --file)")
    p_secret_set.add_argument("name")
    p_secret_set.add_argument("--file", help="Read the value from this file instead of stdin")
    p_secret_set.add_argument("--description")

    p_secret_get = secret_sub.add_parser("get", help="Reveal a value")
    p_secret_get.add_argument("name")
    p_secret_get.add_argument("--version", type=int)
    p_secret_get.add_argument("--out", help="Write to this file instead of stdout")

    secret_sub.add_parser("list", help="List secrets (metadata only)")

    p_secret_versions = secret_sub.add_parser("versions", help="Version history")
    p_secret_versions.add_argument("name")

    p_secret_rollback = secret_sub.add_parser("rollback", help="Restore an earlier version")
    p_secret_rollback.add_argument("name")
    p_secret_rollback.add_argument("--version", type=int, required=True)

    p_secret_destroy = secret_sub.add_parser("destroy", help="Wipe every version's value")
    p_secret_destroy.add_argument("name")

    p_secret.set_defaults(func=cmd_secret)

    p_cert = sub.add_parser("cert", help="Internal PKI: ML-DSA-65 X.509 certificates")
    cert_sub = p_cert.add_subparsers(dest="cert_command", required=True)

    p_cert_ca = cert_sub.add_parser("ca", help="Create this account's internal root CA")
    p_cert_ca.add_argument("--common-name", dest="common_name", required=True)
    p_cert_ca.add_argument("--organization")
    p_cert_ca.add_argument("--valid-days", dest="valid_days", type=int, default=1825)

    p_cert_issue = cert_sub.add_parser("issue", help="Issue a leaf certificate")
    p_cert_issue.add_argument("--common-name", dest="common_name", required=True)
    p_cert_issue.add_argument("--dns", action="append", help="Subject alternative name (repeatable)")
    p_cert_issue.add_argument("--organization")
    p_cert_issue.add_argument("--valid-days", dest="valid_days", type=int, default=90)

    cert_sub.add_parser("list", help="List certificates")

    p_cert_verify = cert_sub.add_parser("verify", help="Check signature, expiry and revocation")
    p_cert_verify.add_argument("certificate_id")

    p_cert_revoke = cert_sub.add_parser("revoke", help="Record a revocation")
    p_cert_revoke.add_argument("certificate_id")
    p_cert_revoke.add_argument("--reason", default="unspecified")

    # Only the two subcommands that actually produce material take these.
    for issuing_parser in (p_cert_ca, p_cert_issue):
        issuing_parser.add_argument("--cert-out", dest="cert_out", help="Write the certificate PEM here")
        issuing_parser.add_argument(
            "--key-out",
            dest="key_out",
            help="Write the private key here (0600). It is returned once and never again.",
        )

    p_cert.set_defaults(func=cmd_cert)

    p_zk = sub.add_parser(
        "zk",
        help="Zero-knowledge mode: keys and encryption that never leave this machine",
    )
    zk_sub = p_zk.add_subparsers(dest="zk_command", required=True)

    p_zk_keygen = zk_sub.add_parser("keygen", help="Generate a keypair locally")
    p_zk_keygen.add_argument("--algorithm", default="ML-KEM-768", choices=["ML-KEM-768", "ML-DSA-65"])
    p_zk_keygen.add_argument("--out", default="qopanza-key.json", help="Where to write the keypair (0600)")

    p_zk_register = zk_sub.add_parser("register", help="Send the PUBLIC half to the platform")
    p_zk_register.add_argument("--key", required=True, help="Key file from 'qopanza zk keygen'")
    p_zk_register.add_argument("--label")
    p_zk_register.add_argument("--rotated-from", dest="rotated_from", help="Chain onto an existing key id")

    p_zk_encrypt = zk_sub.add_parser("encrypt", help="Encrypt locally (stdin, or --in)")
    p_zk_encrypt.add_argument("--key", required=True)
    p_zk_encrypt.add_argument("--in", dest="infile")
    p_zk_encrypt.add_argument("--out")

    p_zk_decrypt = zk_sub.add_parser("decrypt", help="Decrypt locally (stdin, or --in)")
    p_zk_decrypt.add_argument("--key", required=True)
    p_zk_decrypt.add_argument("--in", dest="infile")
    p_zk_decrypt.add_argument("--out")

    p_zk.set_defaults(func=cmd_zk)

    p_pentest = sub.add_parser(
        "pentest",
        help="Run a pentest under an authorization an admin signed in the dashboard",
    )
    pentest_sub = p_pentest.add_subparsers(dest="pentest_command", required=True)
    pentest_sub.add_parser("list", help="Your pentest projects and whether each is authorized")
    p_pt_run = pentest_sub.add_parser("run", help="Start an assessment and wait for it (for CI)")
    p_pt_run.add_argument("--project", help="Project id (or QOPANZA_PENTEST_PROJECT)")
    p_pt_run.add_argument("--no-wait", action="store_true", help="Start it and return at once")
    p_pt_run.add_argument("--timeout", type=float, default=3600, help="Seconds to wait (default 3600)")
    p_pt_run.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "info", "none"],
                          default="high", help="Exit 2 when a finding is at or above this (default high)")
    p_pt_report = pentest_sub.add_parser("report", help="The signed report for a run, with every finding")
    p_pt_report.add_argument("run_id")
    p_pt_upload = pentest_sub.add_parser("upload", help="Analyse a mobile app build (.apk or .ipa)")
    p_pt_upload.add_argument("file")
    p_pt_upload.add_argument("--project", help="Project id (or QOPANZA_PENTEST_PROJECT)")
    p_pt_upload.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "info", "none"],
                             default="high")
    p_pentest.set_defaults(func=cmd_pentest)

    p_eng = sub.add_parser("engineer", help="Your AI Security Engineer: review code, give it work, see what it found")
    eng = p_eng.add_subparsers(dest="engineer_command", required=True)
    eng.add_parser("status", help="Is it at work, and what waits for you")
    p_review = eng.add_parser("review", help="Review a project's code: business logic, access, data, cryptography")
    p_review.add_argument("path", nargs="?", default=".", help="The project's folder (default: .)")
    p_review.add_argument("--changed-since", metavar="REF",
                          help="Only files changed on this branch since REF, for example origin/main")
    p_review.add_argument("--question", default="", help="What to look at in particular")
    p_review.add_argument("--name", help="What this code is called (default: owner/repo from git)")
    p_review.add_argument("--no-wait", action="store_true", help="Send it and return at once")
    p_review.add_argument("--timeout", type=float, default=1800, help="Seconds to wait (default 1800)")
    p_result = eng.add_parser("result", help="The result of a review")
    p_result.add_argument("review_id")
    p_ask = eng.add_parser("ask", help="Give it a job or ask it something, in your own words")
    p_ask.add_argument("text", nargs="+")
    eng.add_parser("jobs", help="What is on its list, and what came of it")
    p_assign = eng.add_parser("assign", help="Put it in charge of an app: find, fix, prove, report")
    p_assign.add_argument("app", help="The app's address, for example shop.acme.com")
    p_assign.add_argument("instruction", nargs="?", default="", help="What matters to you: a deadline, a worry")
    p_assignment = eng.add_parser("assignment", help="How far an assignment is, and what proved each fix")
    p_assignment.add_argument("assignment_id", nargs="?", help="Default: the newest")
    p_value = eng.add_parser("value", help="Problems fixed, how long it took, hours saved")
    p_value.add_argument("--days", type=int, default=30, help="How far back, up to 365")
    p_risks = eng.add_parser("risks", help="Open risks it found")
    for p in (p_review, p_result, p_risks):
        p.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"],
                       default="none" if p is not p_review else "high",
                       help="Exit 2 when a risk is at or above this (default %(default)s)")
    p_fix = eng.add_parser("fix", help="Have it open a pull request that fixes a risk")
    p_fix.add_argument("risk_id")
    p_fixed = eng.add_parser("fixed", help="Say you fixed a risk")
    p_fixed.add_argument("risk_id")
    p_dep = eng.add_parser("deployed", help="Tell it you deployed, so it tests that app next (for CI)")
    p_dep.add_argument("--host", help="The app that was deployed (default: all it covers)")
    p_rep = eng.add_parser("report", help="Its report for the last day")
    p_rep.add_argument("--hours", type=int, default=24, help="How far back, up to 168")
    p_inc = eng.add_parser("incidents", help="Attacks it is handling")
    p_inc.add_argument("--state", choices=["open", "closed", "all"], default="all")
    p_eng.set_defaults(func=cmd_engineer)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except QopanzaAPIError as exc:
        print(f"API error [{exc.status_code}]: {exc.detail}", file=sys.stderr)
        return EXIT_ERROR
    except httpx.TimeoutException:
        base_url = resolve_base_url(load_config())
        print(f"Timed out talking to {base_url}.", file=sys.stderr)
        return EXIT_ERROR
    except httpx.TransportError as exc:
        # The first thing a new install can hit, so it gets a sentence
        # rather than a stack trace. Before this, `qopanza scan .` on a
        # machine that could not reach the API printed seventy lines of
        # httpx internals — which is not an error message, it is a crash,
        # and it read as a broken package rather than a wrong address.
        #
        # TransportError is the base class for connect/read/write/proxy
        # failures, so this covers DNS, refused connections and TLS
        # without enumerating them.
        base_url = resolve_base_url(load_config())
        print(f"Cannot reach the Qopanza API at {base_url}", file=sys.stderr)
        print(f"  ({type(exc).__name__}: {exc})", file=sys.stderr)
        if "localhost" in base_url or "127.0.0.1" in base_url:
            # Almost always a config file written by an older version,
            # which pinned localhost whether or not you asked for it.
            print(
                f"\nThat is a local address, so this is looking for a backend on your\n"
                f"own machine. If you meant the hosted API, repoint it:\n"
                f"\n    qopanza login --base-url {DEFAULT_BASE_URL}\n",
                file=sys.stderr,
            )
        else:
            print(
                "\nCheck your network, or set a different endpoint with\n"
                "QOPANZA_BASE_URL or 'qopanza login --base-url ...'.",
                file=sys.stderr,
            )
        return EXIT_ERROR
    except SystemExit as exc:
        if isinstance(exc.code, str):
            print(exc.code, file=sys.stderr)
            return EXIT_ERROR
        return int(exc.code or 0)
    except BrokenPipeError:  # pragma: no cover
        # Output piped into `head` or similar, which closed early: not an error.
        sys.stderr.close()
        return EXIT_OK
    except KeyboardInterrupt:  # pragma: no cover
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
