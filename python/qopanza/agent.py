"""Connect an AI agent to Qopanza: prove who it is, and ask before it acts.

    from qopanza.agent import QopanzaAgent

    agent = QopanzaAgent.from_env()      # QOPANZA_AGENT_ID, QOPANZA_AGENT_KEY

    if agent.allowed("refund", "invoice:inv_123", {"amount_minor": 75000, "currency": "USD"}):
        issue_refund()

Or guard a tool function, so the check cannot be forgotten:

    @agent.guard("refund", resource=lambda invoice_id, **_: f"invoice:{invoice_id}",
                 parameters=lambda amount_minor, currency, **_: {"amount_minor": amount_minor, "currency": currency})
    def refund(invoice_id: str, amount_minor: int, currency: str) -> None: ...

What it does for you:

* **Signs in.** It signs a one-time challenge with the agent's ML-DSA key
  and trades it for a short-lived credential (``/v1/credentials/exchange``),
  refreshing it before it expires. The private key never leaves this
  process. When the agent is tied to where it runs, it also fetches the
  platform's identity token (GitHub Actions, GitLab CI, Google Cloud).
* **Asks.** ``authorize`` sends the action, the resource and its
  parameters to ``/v1/authorize`` and returns the signed decision.
  ``allowed`` returns ``True`` only for an allow, and ``False`` on anything
  else, including a network error: it fails closed.
* **Approvals.** A request that needs a person comes back with an
  ``approval_id`` and shows up on the dashboard's Approvals tab. Pass
  ``wait=True`` and the call waits for the answer (up to 15 minutes, or
  ``wait=<seconds>``), then returns it, which is ``True`` / an allow only
  if a person approved this exact request:

      if agent.allowed("refund", "invoice:inv_123", {"amount_minor": 75000, "currency": "USD"}, wait=True):
          issue_refund()

  Waiting reads the approval's status; it makes no decisions and opens no
  second approval. Without ``wait``, asking again with the same request
  does the same thing: it returns the same pending approval, and goes ahead
  once after a person approved it.

Needs the native ML-DSA library: ``pip install 'qopanza[agent]'``.
``AsyncQopanzaAgent`` is the same for asyncio code.
"""

from __future__ import annotations

import asyncio
import base64
import functools
import inspect
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Literal, Mapping, Optional, Union

import httpx

from qopanza.client import DEFAULT_BASE_URL, QopanzaAPIError

__all__ = [
    "DEFAULT_WAIT_SECONDS",
    "AgentConfigError",
    "AsyncQopanzaAgent",
    "Attestation",
    "Decision",
    "GitHubActions",
    "GitLabCI",
    "GoogleCloud",
    "Inspection",
    "NotAllowed",
    "QopanzaAgent",
    "exchange_statement",
]

ALGORITHM = "ML-DSA-65"
DEFAULT_AUDIENCE = "qopanza"
# Refresh this long before the credential expires, so a request never
# races its own expiry.
REFRESH_MARGIN_SECONDS = 60
# How long ``wait=True`` waits for a person, and how often it looks.
DEFAULT_WAIT_SECONDS = 15 * 60
_POLL_FIRST, _POLL_GROWTH, _POLL_MAX = 2.0, 1.5, 15.0
_FINAL_APPROVAL_STATES = ("approved", "denied", "expired", "consumed")

_MISSING_LIBOQS = (
    "Signing in as an agent needs the native ML-DSA library (liboqs). Install it with:\n"
    "  pip install 'qopanza[agent]'\n"
    "The first import builds liboqs once, which needs git, cmake and a C compiler:\n"
    "  Debian/Ubuntu: apt-get install -y git cmake build-essential\n"
    "  macOS:         brew install cmake\n"
    "Then check the setup with: qopanza agent check"
)

Parameters = Mapping[str, Union[str, int, bool]]


class AgentConfigError(Exception):
    """The agent is not set up to sign in (missing ID, key, or platform token)."""


class NotAllowed(Exception):
    """Raised by ``require`` and ``guard`` when the answer is not an allow."""

    def __init__(self, decision: "Decision"):
        self.decision = decision
        super().__init__(f"{decision.outcome}: {decision.reason}")


@dataclass(frozen=True)
class Decision:
    """Qopanza's answer to one request, as signed."""

    outcome: str  # "allow" | "deny" | "approval_required"
    allowed: bool
    reason: str
    decision_id: str
    approval_id: Optional[str]
    approval_expires_at: Optional[str]
    matched_rules: list
    receipt: str
    signature: str
    signing_key_id: str
    replayed: bool
    # What was asked, so `retry` can send exactly the same request.
    request: dict = field(repr=False)

    @property
    def needs_approval(self) -> bool:
        return self.outcome == "approval_required"


@dataclass(frozen=True)
class Inspection:
    """What /v1/inspect found in content an agent is about to read or send."""

    verdict: str  # "clean" | "review" | "block"
    findings: list
    note: str
    redacted: Optional[str] = None  # outbound only: the content with each finding replaced

    @property
    def blocked(self) -> bool:
        return self.verdict == "block"


# Where inbound content came from, for inspect_inbound(source=...).
Source = Literal["web", "email", "document", "tool_result", "user", "other"]


def _inspection(data: dict) -> Inspection:
    return Inspection(verdict=data["verdict"], findings=list(data.get("findings") or []),
                      note=data.get("note", ""), redacted=data.get("redacted"))


def _inspect_body(content: str, direction: str, source: Optional[str], ignore: Optional[list]) -> dict:
    body: dict[str, Any] = {"content": content, "direction": direction}
    if source:
        body["source"] = source
    if ignore:
        body["ignore"] = list(ignore)
    return body


def exchange_statement(identity_id: str, audience: str, nonce: str, issued_at: int) -> bytes:
    """The exact bytes an agent signs to get a credential (see docs/access.md)."""
    return "\n".join(["qopanza/credential-exchange/v1", identity_id, audience, nonce, str(issued_at)]).encode()


def _liboqs_signer(private_key: bytes) -> Callable[[bytes], bytes]:
    try:
        import oqs  # type: ignore
    except ImportError as exc:  # pragma: no cover - depends on install
        raise AgentConfigError(_MISSING_LIBOQS) from exc

    def sign(message: bytes) -> bytes:
        with oqs.Signature(ALGORITHM, private_key) as signer:
            return signer.sign(message)

    return sign


# ---- Where it runs ---------------------------------------------------------------


class Attestation:
    """Fetches the platform identity token sent with each credential exchange."""

    def token(self, http: httpx.Client) -> str:  # pragma: no cover - interface
        raise NotImplementedError

    async def atoken(self, http: httpx.AsyncClient) -> str:  # pragma: no cover - interface
        raise NotImplementedError


class GitHubActions(Attestation):
    """The workflow's OIDC token. The job needs ``permissions: id-token: write``."""

    def __init__(self, audience: str = DEFAULT_AUDIENCE):
        self.audience = audience

    def _request(self) -> tuple[str, dict]:
        url = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL")
        bearer = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
        if not url or not bearer:
            raise AgentConfigError(
                "No GitHub Actions identity token is available. Add `permissions: id-token: write` to the job."
            )
        joiner = "&" if "?" in url else "?"
        return f"{url}{joiner}audience={self.audience}", {"Authorization": f"bearer {bearer}"}

    def token(self, http: httpx.Client) -> str:
        url, headers = self._request()
        resp = http.get(url, headers=headers)
        resp.raise_for_status()
        return resp.json()["value"]

    async def atoken(self, http: httpx.AsyncClient) -> str:
        url, headers = self._request()
        resp = await http.get(url, headers=headers)
        resp.raise_for_status()
        return resp.json()["value"]


class GitLabCI(Attestation):
    """A job ``id_tokens`` entry, read from its environment variable."""

    def __init__(self, variable: str = "QOPANZA_ATTESTATION"):
        self.variable = variable

    def _read(self) -> str:
        value = os.environ.get(self.variable)
        if not value:
            raise AgentConfigError(
                f"No GitLab ID token in ${self.variable}. Add `id_tokens: {{{self.variable}: {{aud: qopanza}}}}` "
                "to the job."
            )
        return value

    def token(self, http: httpx.Client) -> str:
        return self._read()

    async def atoken(self, http: httpx.AsyncClient) -> str:
        return self._read()


class GoogleCloud(Attestation):
    """An identity token from the metadata server (Cloud Run, GKE, Compute Engine, Functions)."""

    URL = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity"

    def __init__(self, audience: str = DEFAULT_AUDIENCE):
        self.audience = audience

    def _params(self) -> dict:
        return {"audience": self.audience, "format": "full"}

    def token(self, http: httpx.Client) -> str:
        resp = http.get(self.URL, params=self._params(), headers={"Metadata-Flavor": "Google"})
        resp.raise_for_status()
        return resp.text.strip()

    async def atoken(self, http: httpx.AsyncClient) -> str:
        resp = await http.get(self.URL, params=self._params(), headers={"Metadata-Flavor": "Google"})
        resp.raise_for_status()
        return resp.text.strip()


_PLATFORMS: dict[str, Callable[[str], Attestation]] = {
    "github_actions": lambda aud: GitHubActions(aud),
    "gitlab_ci": lambda aud: GitLabCI(),
    "google_cloud": lambda aud: GoogleCloud(aud),
}


# ---- Shared by the sync and async agents --------------------------------------------


def _api_root(base_url: str) -> str:
    root = base_url.rstrip("/")
    return root[: -len("/v1")] if root.endswith("/v1") else root


def _raise_for(resp: httpx.Response, hint: str = "") -> None:
    if resp.status_code < 400:
        return
    try:
        detail = resp.json().get("detail", resp.text)
    except ValueError:
        detail = resp.text
    raise QopanzaAPIError(resp.status_code, f"{detail}{(' ' + hint) if hint else ''}")


_EXCHANGE_HINT = (
    "Check QOPANZA_AGENT_ID and QOPANZA_AGENT_KEY, that the agent is not revoked, and, if it is tied to where it "
    "runs, that this is that workload."
)


class _Base:
    def __init__(
        self,
        identity_id: str,
        private_key: Union[bytes, str, None] = None,
        *,
        base_url: str = DEFAULT_BASE_URL,
        audience: str = DEFAULT_AUDIENCE,
        ttl: Optional[int] = None,
        attestation: Optional[Attestation] = None,
        signer: Optional[Callable[[bytes], bytes]] = None,
    ):
        if not identity_id:
            raise AgentConfigError("The agent ID is missing. Copy it from Access & agents → Agents.")
        if signer is None:
            if not private_key:
                raise AgentConfigError("The agent's private key is missing (base64, as shown once at registration).")
            key = base64.b64decode(private_key) if isinstance(private_key, str) else private_key
            signer = _liboqs_signer(key)
        self.identity_id = identity_id
        self.audience = audience
        self.ttl = ttl
        self.attestation = attestation
        self._sign = signer
        self._root = _api_root(base_url)
        self._token: Optional[str] = None
        self._expires_at = 0.0

    @classmethod
    def _env(cls, **overrides: Any) -> dict:
        platform = os.environ.get("QOPANZA_ATTESTATION_PLATFORM", "").strip()
        audience = os.environ.get("QOPANZA_ATTESTATION_AUDIENCE", DEFAULT_AUDIENCE)
        if platform and platform not in _PLATFORMS:
            raise AgentConfigError(f"QOPANZA_ATTESTATION_PLATFORM must be one of {', '.join(_PLATFORMS)}.")
        options = {
            "identity_id": os.environ.get("QOPANZA_AGENT_ID", ""),
            "private_key": os.environ.get("QOPANZA_AGENT_KEY", ""),
            "base_url": os.environ.get("QOPANZA_BASE_URL", DEFAULT_BASE_URL),
            "attestation": _PLATFORMS[platform](audience) if platform else None,
        }
        options.update(overrides)
        return options

    def _fresh(self) -> bool:
        return bool(self._token) and self._expires_at - time.time() > REFRESH_MARGIN_SECONDS

    def _exchange_body(self, attestation_token: Optional[str]) -> dict:
        nonce = secrets.token_urlsafe(24)
        issued_at = int(time.time())
        signature = self._sign(exchange_statement(self.identity_id, self.audience, nonce, issued_at))
        body: dict[str, Any] = {
            "identity_id": self.identity_id,
            "audience": self.audience,
            "nonce": nonce,
            "issued_at": issued_at,
            "signature": base64.b64encode(signature).decode(),
        }
        if self.ttl:
            body["ttl"] = self.ttl
        if attestation_token:
            body["attestation_token"] = attestation_token
        return body

    def _keep(self, resp: httpx.Response) -> str:
        _raise_for(resp, _EXCHANGE_HINT if resp.status_code == 401 else "")
        data = resp.json()
        self._token = data["access_token"]
        self._expires_at = time.time() + int(data["expires_in"])
        return self._token

    @staticmethod
    def _request(action: str, resource: str, parameters: Optional[Parameters], approval_id, idempotency_key) -> dict:
        body: dict[str, Any] = {"action": action, "resource": resource, "parameters": dict(parameters or {})}
        if approval_id:
            body["approval_id"] = approval_id
        if idempotency_key:
            body["idempotency_key"] = idempotency_key
        return body

    @staticmethod
    def _decision(resp: httpx.Response, request: dict) -> Decision:
        _raise_for(resp)
        d = resp.json()
        return Decision(
            outcome=d["outcome"],
            allowed=bool(d["allowed"]),
            reason=d.get("reason", ""),
            decision_id=d["decision_id"],
            approval_id=d.get("approval_id"),
            approval_expires_at=d.get("approval_expires_at"),
            matched_rules=list(d.get("matched_rules") or []),
            receipt=d.get("receipt", ""),
            signature=d.get("signature", ""),
            signing_key_id=d.get("signing_key_id", ""),
            replayed=bool(d.get("replayed", False)),
            request=request,
        )

    @staticmethod
    def _retry_request(decision: Decision) -> dict:
        if not decision.approval_id:
            raise ValueError("This decision did not ask for an approval, so there is nothing to retry with.")
        return {**decision.request, "approval_id": decision.approval_id}


def _wait_seconds(wait: Union[bool, float, None]) -> Optional[float]:
    """``wait=True`` is the default wait; a number is seconds; False or 0 is no wait."""
    if wait is True:
        return float(DEFAULT_WAIT_SECONDS)
    if not wait:
        return None
    return float(wait)


def _resolve(value: Any, args: tuple, kwargs: dict) -> Any:
    """A guard's resource or parameters: a fixed value, or computed from the call's arguments."""
    return value(*args, **kwargs) if callable(value) else value


# ---- The agent ----------------------------------------------------------------------------


class QopanzaAgent(_Base):
    """An AI agent's connection to Qopanza, for ordinary (synchronous) code."""

    def __init__(self, identity_id: str, private_key: Union[bytes, str, None] = None, *,
                 http_client: Optional[httpx.Client] = None, timeout: float = 10.0, **options: Any):
        super().__init__(identity_id, private_key, **options)
        self._http = http_client or httpx.Client(timeout=timeout)
        self._owns_http = http_client is None
        self._lock = threading.Lock()
        self._sleep = time.sleep

    @classmethod
    def from_env(cls, **overrides: Any) -> "QopanzaAgent":
        """From QOPANZA_AGENT_ID, QOPANZA_AGENT_KEY, QOPANZA_BASE_URL and QOPANZA_ATTESTATION_PLATFORM."""
        return cls(**cls._env(**overrides))

    def credential(self) -> str:
        """A live credential for this agent, signing in again when it is about to expire."""
        with self._lock:
            if self._fresh():
                return self._token  # type: ignore[return-value]
            token = self.attestation.token(self._http) if self.attestation else None
            resp = self._http.post(f"{self._root}/v1/credentials/exchange", json=self._exchange_body(token))
            return self._keep(resp)

    def _ask(self, body: dict) -> Decision:
        resp = self._http.post(f"{self._root}/v1/authorize", json=body,
                               headers={"Authorization": f"Bearer {self.credential()}"})
        if resp.status_code == 401:
            # Revoked or expired early: sign in again once, then give up.
            self._token = None
            resp = self._http.post(f"{self._root}/v1/authorize", json=body,
                                   headers={"Authorization": f"Bearer {self.credential()}"})
        return self._decision(resp, body)

    def authorize(self, action: str, resource: str, parameters: Optional[Parameters] = None, *,
                  approval_id: Optional[str] = None, idempotency_key: Optional[str] = None,
                  wait: Union[bool, float] = False) -> Decision:
        """Ask whether the agent may do `action` on `resource`. Money is whole cents (75000 is $750.00).

        ``wait=True`` (or seconds): if a person must approve, wait for their answer and return it.
        """
        decision = self._ask(self._request(action, resource, parameters, approval_id, idempotency_key))
        timeout = _wait_seconds(wait)
        if timeout and decision.needs_approval:
            return self.wait_for_approval(decision, timeout=timeout)
        return decision

    def _inspect(self, body: dict) -> Inspection:
        url = f"{self._root}/v1/inspect"
        resp = self._http.post(url, json=body, headers={"Authorization": f"Bearer {self.credential()}"})
        if resp.status_code == 401:
            self._token = None
            resp = self._http.post(url, json=body, headers={"Authorization": f"Bearer {self.credential()}"})
        _raise_for(resp)
        return _inspection(resp.json())

    def inspect_inbound(self, content: str, *, source: Optional[Source] = None) -> Inspection:
        """Before the agent reads it (a page, an email, a document, a tool result): instructions hidden in it?

        ``source`` is one of "web", "email", "document", "tool_result", "user" or "other".

        ``.blocked`` means do not pass it to the model. Pattern-based: it lowers the risk; keep each
        action behind ``authorize`` too.
        """
        return self._inspect(_inspect_body(content, "inbound", source, None))

    def inspect_outbound(self, content: str, *, ignore: Optional[list] = None) -> Inspection:
        """Before the agent sends it: secrets or personal data in it? ``.redacted`` is the safe version."""
        return self._inspect(_inspect_body(content, "outbound", None, ignore))

    def mcp_gateway_url(self, server_id: str) -> str:
        """The MCP endpoint for a server registered with Qopanza's gateway (Access & agents → MCP servers)."""
        return f"{self._root}/v1/mcp/servers/{server_id}/gateway"

    def mcp_headers(self) -> dict:
        """Headers for an MCP client talking to the gateway: this agent's live credential, refreshed as needed."""
        return {"Authorization": f"Bearer {self.credential()}"}

    def approval_status(self, approval_id: str) -> str:
        """pending, approved, denied, expired or consumed. Reading it decides nothing."""
        url = f"{self._root}/v1/authorize/approvals/{approval_id}"
        resp = self._http.get(url, headers={"Authorization": f"Bearer {self.credential()}"})
        if resp.status_code == 401:
            self._token = None
            resp = self._http.get(url, headers={"Authorization": f"Bearer {self.credential()}"})
        _raise_for(resp)
        return resp.json()["status"]

    def wait_for_approval(self, decision: Decision, *, timeout: float = DEFAULT_WAIT_SECONDS) -> Decision:
        """Wait until a person answers, then return Qopanza's signed answer for this exact request.

        An allow only if they approved it. If nobody answers within ``timeout`` seconds, the
        still-pending decision comes back (not allowed); asking again later picks it up.
        """
        if not decision.needs_approval:
            return decision
        deadline = time.monotonic() + timeout
        interval = _POLL_FIRST
        while True:
            if self.approval_status(decision.approval_id) in _FINAL_APPROVAL_STATES:  # type: ignore[arg-type]
                return self.retry(decision)
            left = deadline - time.monotonic()
            if left <= 0:
                return decision
            self._sleep(min(interval, left))
            interval = min(interval * _POLL_GROWTH, _POLL_MAX)

    def allowed(self, action: str, resource: str, parameters: Optional[Parameters] = None, **kw: Any) -> bool:
        """True only for an allow. Fails closed: any error, refusal or pending approval is False."""
        try:
            return self.authorize(action, resource, parameters, **kw).allowed
        except Exception:  # noqa: BLE001 - failing closed is the point
            return False

    def require(self, action: str, resource: str, parameters: Optional[Parameters] = None, **kw: Any) -> Decision:
        """Like authorize, but raises NotAllowed unless the answer is an allow."""
        decision = self.authorize(action, resource, parameters, **kw)
        if not decision.allowed:
            raise NotAllowed(decision)
        return decision

    def retry(self, decision: Decision) -> Decision:
        """After a person approved it: the exact same request, with its approval. Works once."""
        return self._ask(self._retry_request(decision))

    def guard(self, action: str, *, resource: Any, parameters: Any = None,
              wait: Union[bool, float] = False) -> Callable:
        """Decorate a tool function so it runs only when Qopanza allows it; otherwise NotAllowed is raised.

        ``wait=True``: when a person must approve, wait for them before running (or raising).
        """
        def wrap(fn: Callable) -> Callable:
            @functools.wraps(fn)
            def guarded(*args: Any, **kwargs: Any) -> Any:
                self.require(action, _resolve(resource, args, kwargs), _resolve(parameters, args, kwargs),
                             wait=wait)
                return fn(*args, **kwargs)
            return guarded
        return wrap

    def close(self) -> None:
        if self._owns_http:
            self._http.close()

    def __enter__(self) -> "QopanzaAgent":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class AsyncQopanzaAgent(_Base):
    """The same, for asyncio code."""

    def __init__(self, identity_id: str, private_key: Union[bytes, str, None] = None, *,
                 http_client: Optional[httpx.AsyncClient] = None, timeout: float = 10.0, **options: Any):
        super().__init__(identity_id, private_key, **options)
        self._http = http_client or httpx.AsyncClient(timeout=timeout)
        self._owns_http = http_client is None
        self._lock = asyncio.Lock()
        self._sleep = asyncio.sleep

    @classmethod
    def from_env(cls, **overrides: Any) -> "AsyncQopanzaAgent":
        return cls(**cls._env(**overrides))

    async def credential(self) -> str:
        async with self._lock:
            if self._fresh():
                return self._token  # type: ignore[return-value]
            token = await self.attestation.atoken(self._http) if self.attestation else None
            resp = await self._http.post(f"{self._root}/v1/credentials/exchange", json=self._exchange_body(token))
            return self._keep(resp)

    async def _ask(self, body: dict) -> Decision:
        resp = await self._http.post(f"{self._root}/v1/authorize", json=body,
                                     headers={"Authorization": f"Bearer {await self.credential()}"})
        if resp.status_code == 401:
            self._token = None
            resp = await self._http.post(f"{self._root}/v1/authorize", json=body,
                                         headers={"Authorization": f"Bearer {await self.credential()}"})
        return self._decision(resp, body)

    async def authorize(self, action: str, resource: str, parameters: Optional[Parameters] = None, *,
                        approval_id: Optional[str] = None, idempotency_key: Optional[str] = None,
                        wait: Union[bool, float] = False) -> Decision:
        decision = await self._ask(self._request(action, resource, parameters, approval_id, idempotency_key))
        timeout = _wait_seconds(wait)
        if timeout and decision.needs_approval:
            return await self.wait_for_approval(decision, timeout=timeout)
        return decision

    async def _inspect(self, body: dict) -> Inspection:
        url = f"{self._root}/v1/inspect"
        resp = await self._http.post(url, json=body, headers={"Authorization": f"Bearer {await self.credential()}"})
        if resp.status_code == 401:
            self._token = None
            resp = await self._http.post(url, json=body,
                                         headers={"Authorization": f"Bearer {await self.credential()}"})
        _raise_for(resp)
        return _inspection(resp.json())

    async def inspect_inbound(self, content: str, *, source: Optional[Source] = None) -> Inspection:
        return await self._inspect(_inspect_body(content, "inbound", source, None))

    async def inspect_outbound(self, content: str, *, ignore: Optional[list] = None) -> Inspection:
        return await self._inspect(_inspect_body(content, "outbound", None, ignore))

    def mcp_gateway_url(self, server_id: str) -> str:
        return f"{self._root}/v1/mcp/servers/{server_id}/gateway"

    async def mcp_headers(self) -> dict:
        return {"Authorization": f"Bearer {await self.credential()}"}

    async def approval_status(self, approval_id: str) -> str:
        url = f"{self._root}/v1/authorize/approvals/{approval_id}"
        resp = await self._http.get(url, headers={"Authorization": f"Bearer {await self.credential()}"})
        if resp.status_code == 401:
            self._token = None
            resp = await self._http.get(url, headers={"Authorization": f"Bearer {await self.credential()}"})
        _raise_for(resp)
        return resp.json()["status"]

    async def wait_for_approval(self, decision: Decision, *, timeout: float = DEFAULT_WAIT_SECONDS) -> Decision:
        if not decision.needs_approval:
            return decision
        deadline = time.monotonic() + timeout
        interval = _POLL_FIRST
        while True:
            if await self.approval_status(decision.approval_id) in _FINAL_APPROVAL_STATES:  # type: ignore[arg-type]
                return await self.retry(decision)
            left = deadline - time.monotonic()
            if left <= 0:
                return decision
            await self._sleep(min(interval, left))
            interval = min(interval * _POLL_GROWTH, _POLL_MAX)

    async def allowed(self, action: str, resource: str, parameters: Optional[Parameters] = None, **kw: Any) -> bool:
        try:
            return (await self.authorize(action, resource, parameters, **kw)).allowed
        except Exception:  # noqa: BLE001 - failing closed is the point
            return False

    async def require(self, action: str, resource: str, parameters: Optional[Parameters] = None,
                      **kw: Any) -> Decision:
        decision = await self.authorize(action, resource, parameters, **kw)
        if not decision.allowed:
            raise NotAllowed(decision)
        return decision

    async def retry(self, decision: Decision) -> Decision:
        return await self._ask(self._retry_request(decision))

    def guard(self, action: str, *, resource: Any, parameters: Any = None,
              wait: Union[bool, float] = False) -> Callable:
        """Decorate an async tool function so it runs only when Qopanza allows it."""
        def wrap(fn: Callable) -> Callable:
            if not inspect.iscoroutinefunction(fn):
                raise TypeError("AsyncQopanzaAgent.guard wraps async functions; use QopanzaAgent for sync ones.")

            @functools.wraps(fn)
            async def guarded(*args: Any, **kwargs: Any) -> Any:
                await self.require(action, _resolve(resource, args, kwargs), _resolve(parameters, args, kwargs),
                                   wait=wait)
                return await fn(*args, **kwargs)
            return guarded
        return wrap

    async def aclose(self) -> None:
        if self._owns_http:
            await self._http.aclose()

    async def __aenter__(self) -> "AsyncQopanzaAgent":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.aclose()
