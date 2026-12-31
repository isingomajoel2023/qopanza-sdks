"""The AI Security Engineer, from your code or your pipeline.

    from qopanza import QopanzaClient

    with QopanzaClient(api_key=key) as client:
        review = client.engineer.review_folder(".")          # reads the project, waits, returns the risks
        for risk in review["risks"]:
            print(risk["severity"], risk["path"], risk["line"], risk["title"])

        client.engineer.ask("Is our refund flow safe?")      # gives it a job, in your own words

The key must be made by an admin of your account. It can give the engineer
work and read what it finds. Hiring it, approving what it asks, signing a
test and accepting a risk are done by a person, in the dashboard.
"""

from __future__ import annotations

import os
import re
import subprocess
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Iterable, Mapping, Optional, Union

if TYPE_CHECKING:  # pragma: no cover
    from qopanza.client import QopanzaClient

MAX_FILES = 400
MAX_BYTES = 3_000_000
_MAX_FILE_BYTES = 300_000

_CODE = re.compile(
    r"\.(js|jsx|ts|tsx|mjs|cjs|vue|svelte|py|rb|go|php|java|kt|swift|dart|cs|rs|sql|rules|graphql|proto|sh|toml|ya?ml"
    r"|json|tf|conf|html)$|(^|/)(Dockerfile|Procfile|Gemfile)$", re.I)
_SKIP = re.compile(
    r"(^|/)(node_modules|dist|build|\.next|out|coverage|vendor|\.git|\.venv|venv|__pycache__|\.netlify|\.vercel|"
    r"__snapshots__)/|\.min\.(js|css)$|(^|/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|"
    r"composer\.lock)$", re.I)
_SECRET = re.compile(
    r"(^|/)(\.env[^/]*|\.npmrc|\.pypirc|\.netrc|[^/]*\.(pem|key|p12|pfx|jks|keystore|tfvars|tfstate)|"
    r"id_(rsa|ed25519|ecdsa)[^/]*|credentials[^/]*|secrets?\.[^/]*|service-?account[^/]*\.json)$", re.I)
_FIRST = re.compile(
    r"auth|login|signin|session|token|passw|role|permission|policy|policies|rls|admin|pay|bill|stripe|checkout|refund|"
    r"order|invoice|credit|coupon|webhook|api|route|server|middleware|user|account|tenant|upload|query|schema|"
    r"migration|agent|llm|prompt|crypt|sign", re.I)
_LATER = re.compile(
    r"(^|/)(tests?|__tests__|spec|e2e|docs?|examples?|stories|fixtures|locales?|i18n|public|assets)/|"
    r"\.(test|spec|stories)\.", re.I)


def _git(folder: Path, *args: str) -> Optional[list[str]]:
    try:
        done = subprocess.run(["git", "-C", str(folder), *args], capture_output=True, check=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return [p for p in done.stdout.decode("utf-8", "replace").split("\0") if p]


def _listed(folder: Path) -> list[str]:
    found = _git(folder, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    if found is not None:
        return found
    found = []
    for here, dirs, names in os.walk(folder):
        at = Path(here).relative_to(folder).as_posix()
        prefix = "" if at == "." else f"{at}/"
        dirs[:] = [d for d in dirs if not _SKIP.search(f"{prefix}{d}/")]
        found += [prefix + n for n in names]
        if len(found) > 50_000:
            break
    return found


def collect_code(folder: Union[str, Path] = ".", *, changed_since: Optional[str] = None) -> tuple[dict[str, str], int]:
    """The code worth reviewing in a folder, as {path: content}, and how many files did not fit.

    What git ignores, builds, libraries and files that hold secrets (.env,
    keys) are left out: they never leave this machine. In a project too big
    to send whole, the files that handle sign-in, money, data and admin work
    go first. `changed_since="origin/main"` takes only the files changed on
    this branch since then.
    """
    root = Path(folder).resolve()
    if not root.is_dir():
        raise ValueError(f"{folder} is not a folder.")
    if changed_since is None:
        paths = _listed(root)
    else:
        if changed_since.startswith("-"):
            raise ValueError("changed_since must be a branch, a tag or a commit.")
        changed = _git(root, "diff", "--name-only", "-z", "--relative", "--diff-filter=d", f"{changed_since}...HEAD")
        if changed is None:
            raise ValueError(f"git could not compare with {changed_since}. In CI, fetch the full history first.")
        paths = changed
    paths = sorted({p for p in paths if _CODE.search(p) and not _SKIP.search(p) and not _SECRET.search(p)},
                   key=lambda p: ((0 if _FIRST.search(p) else 1) + (2 if _LATER.search(p) else 0), p))
    files: dict[str, str] = {}
    size = skipped = 0
    for path in paths:
        try:
            real = (root / path).resolve(strict=True)
            # A link in the project must not reach a file outside it.
            if root not in real.parents or _SECRET.search(real.as_posix()):
                continue
            weight = real.stat().st_size
            if weight > _MAX_FILE_BYTES or len(files) >= MAX_FILES or size + weight > MAX_BYTES:
                skipped += 1
                continue
            content = real.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "\0" in content:
            continue
        files[path] = content
        size += weight
    return files, skipped


class Engineer:
    """`client.engineer`: give the AI Security Engineer work and read what it finds."""

    def __init__(self, client: "QopanzaClient"):
        self._client = client

    def _call(self, method: str, path: str, **kwargs: Any) -> Any:
        return self._client._request(method, path, **kwargs)

    # -- reviewing code ----------------------------------------------------

    def review_code(self, files: Mapping[str, str], *, name: str = "your code", question: str = "") -> dict[str, Any]:
        """Send code to be reviewed: {path: content}. Returns at once; see `wait_for_review`.

        Use the same `name` each time (for example the repository): risks
        whose code is gone are then closed.
        """
        return self._call("POST", "/engineer/code-reviews", timeout=120, json={
            "name": name, "question": question, "files": [{"path": p, "content": c} for p, c in files.items()]})

    def get_review(self, review_id: str) -> dict[str, Any]:
        return self._call("GET", f"/engineer/code-reviews/{review_id}")

    def wait_for_review(self, review_id: str, *, timeout: float = 1800, poll_every: float = 10,
                        on_progress: Optional[Callable[[dict[str, Any]], None]] = None) -> dict[str, Any]:
        """Wait until the review is done or failed, and return it. Raises TimeoutError; the review goes on."""
        deadline = time.monotonic() + timeout
        while True:
            review = self.get_review(review_id)
            if on_progress is not None:
                on_progress(review)
            if review["status"] not in ("queued", "working"):
                return review
            if time.monotonic() >= deadline:
                raise TimeoutError(f"Review {review_id} still {review['status']} after {timeout:.0f}s")
            time.sleep(poll_every)

    def review_folder(self, folder: Union[str, Path] = ".", *, name: Optional[str] = None, question: str = "",
                      changed_since: Optional[str] = None, timeout: float = 1800) -> dict[str, Any]:
        """Review a project on this machine and wait for the result. Secrets and ignored files are not sent."""
        files, _ = collect_code(folder, changed_since=changed_since)
        if not files:
            raise ValueError("There is no code to review there.")
        sent = self.review_code(files, name=name or Path(folder).resolve().name, question=question)
        return self.wait_for_review(sent["id"], timeout=timeout)

    # -- giving it work ----------------------------------------------------

    def ask(self, text: str) -> dict[str, Any]:
        """Tell it what you need, in your own words. It answers, and starts within a minute (`jobs`)."""
        return self._call("POST", "/engineer/messages", json={"text": text}, timeout=90)

    def jobs(self) -> list[dict[str, Any]]:
        """Its list: what you asked for with what came of it, and its standing jobs."""
        return self._call("GET", "/engineer/jobs")

    def assign(self, app: str, instruction: str = "") -> dict[str, Any]:
        """Put it in charge of an app, start to finish: find, decide, fix, prove, report.

        `app` is its address. It works by itself and stops only for a
        person's yes. Follow it with `assignment`.
        """
        return self._call("POST", "/engineer/assignments", json={"app": app, "instruction": instruction})

    def assignments(self) -> list[dict[str, Any]]:
        """Its assignments, newest first, with how far each is."""
        return self._call("GET", "/engineer/assignments")

    def assignment(self, assignment_id: str) -> dict[str, Any]:
        """One assignment: every problem with why it came in that order and what proved it fixed, and every step."""
        return self._call("GET", f"/engineer/assignments/{assignment_id}")

    def assignment_record(self, assignment_id: str) -> dict[str, Any]:
        """The signed record of a finished assignment, for an auditor."""
        return self._call("GET", f"/engineer/assignments/{assignment_id}/record")

    def value(self, days: int = 30) -> dict[str, Any]:
        """Problems proven fixed, how long that took, and an estimate of the hours it saved."""
        return self._call("GET", "/engineer/value", params={"days": days})

    def deployed(self, host: Optional[str] = None) -> dict[str, Any]:
        """Tell it you deployed: it learns what changed and tests that app next."""
        return self._call("POST", "/engineer/deploys", json={"host": host})

    # -- what it knows -----------------------------------------------------

    def status(self) -> dict[str, Any]:
        """Whether it is hired and at work, which apps it covers, and how many things wait for a person."""
        return self._call("GET", "/engineer")

    def waiting_for_you(self) -> list[dict[str, Any]]:
        """What needs a person's yes. Answer it in the dashboard."""
        rows = self._call("GET", "/engineer/activity", params={"status": "needs_approval"})
        return [r for r in rows if r["needs"] == "approval"]

    def risks(self, statuses: Iterable[str] = ("open", "fixing")) -> list[dict[str, Any]]:
        """The risks it found by reading and reasoning, most serious first."""
        wanted = set(statuses)
        return [r for r in self._call("GET", "/engineer/risks") if r["status"] in wanted]

    def fix_risk(self, risk_id: str) -> dict[str, Any]:
        """Have it write the fix, as a pull request that a person merges. Needs GitHub connected."""
        return self._call("POST", f"/engineer/risks/{risk_id}/fix")

    def mark_fixed(self, risk_id: str) -> dict[str, Any]:
        """Say you fixed it. It looks again at its next review."""
        return self._call("PATCH", f"/engineer/risks/{risk_id}", json={"status": "fixed"})

    def report(self, hours: int = 24) -> dict[str, Any]:
        """Its report for the last `hours` (up to 168): {"headline", "text"}."""
        return self._call("GET", "/engineer/report", params={"hours": hours})

    # -- attacks -----------------------------------------------------------

    def incidents(self, state: str = "all") -> list[dict[str, Any]]:
        """Attacks it is handling or handled, newest first. `state`: open, closed or all."""
        return self._call("GET", "/secops/incidents", params={"state": state})

    def report_incident(self, text: str) -> dict[str, Any]:
        """Something happened (a stolen laptop, a hacked account): it opens an incident within a minute."""
        return self._call("POST", "/secops/incidents", json={"text": text})

    def send_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        """Send what happens in your app (sign-ins, exports, role changes) for it to watch. Up to 500 at a time."""
        return self._call("POST", "/secops/events", json=events)

    def may_use(self, who: str, what: str) -> bool:
        """Ask before giving someone, or an AI agent, a restricted account or data. False when they may not."""
        return bool(self._call("POST", "/access/restricted/check", json={"who": who, "resource": what})["allowed"])
