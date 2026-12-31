"""`client.engineer` and `qopanza engineer`, against a fake API."""

from __future__ import annotations

import json
import subprocess

import httpx
import pytest

from qopanza import cli
from qopanza.client import QopanzaClient
from qopanza.engineer import collect_code

RISK = {"id": "r1", "app": None, "category": "Business logic", "severity": "high", "title": "Anyone can refund",
        "repository": "acme/shop", "path": "api/refund.py", "line": 3, "evidence": "x", "why": "Money leaves.",
        "recommendation": "Check the owner.", "fix_in_code": False, "status": "open", "link": ""}
REVIEW = {"id": "rev", "name": "acme/shop", "status": "queued", "files": 2, "left_out": [], "summary": "",
          "risks": [], "closed": []}


@pytest.fixture(autouse=True)
def isolated_config(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CONFIG_PATH", tmp_path / "config.json")
    monkeypatch.setattr("qopanza.engineer.time.sleep", lambda s: None)
    monkeypatch.delenv("QOPANZA_API_KEY", raising=False)
    monkeypatch.delenv("QOPANZA_BASE_URL", raising=False)


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "shop"
    for path, text in {
        "api/refund.py": "def refund(): ...", "lib/fmt.py": "x = 1", ".env": "KEY=sk_live_1", "server.pem": "secret",
        "node_modules/x/index.js": "1", "private/notes.py": "ignored", ".gitignore": "private/\nnode_modules/\n",
    }.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text)
    return root


def git(root, *args):
    subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t", *args], check=True,
                   capture_output=True)


def api(monkeypatch, *answers):
    seen = []
    queue = list(answers)

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path, json.loads(request.content) if request.content else None))
        answer = queue.pop(0)
        return answer if isinstance(answer, httpx.Response) else httpx.Response(200, json=answer)

    client = QopanzaClient(api_key="qsk_test")
    client._client = httpx.Client(base_url="https://api.test/v1", transport=httpx.MockTransport(handler))
    monkeypatch.setattr(cli, "make_client", lambda config: client)
    return client, seen


@pytest.mark.parametrize("with_git", [True, False])
def test_secrets_libraries_and_links_out_of_the_project_are_never_collected(project, tmp_path, with_git):
    if with_git:
        git(project, "init", "-q")
    (tmp_path / "elsewhere.py").write_text("not yours")
    (project / "link.py").symlink_to(tmp_path / "elsewhere.py")
    (project / "config.py").symlink_to(project / ".env")
    files, skipped = collect_code(project)
    expected = ["api/refund.py", "lib/fmt.py"] + ([] if with_git else ["private/notes.py"])
    assert list(files) == expected and skipped == 0


def test_a_big_project_sends_what_matters_first(project, monkeypatch):
    monkeypatch.setattr("qopanza.engineer.MAX_FILES", 1)
    files, skipped = collect_code(project)
    assert list(files) == ["api/refund.py"] and skipped == 2


def test_only_what_changed_on_the_branch(project, monkeypatch):
    git(project, "init", "-q", "-b", "main")
    git(project, "add", "."), git(project, "commit", "-qm", "one")
    git(project, "checkout", "-qb", "feature")
    (project / "lib/fmt.py").write_text("x = 2")
    git(project, "commit", "-qam", "two")
    assert list(collect_code(project, changed_since="main")[0]) == ["lib/fmt.py"]
    with pytest.raises(ValueError, match="could not compare"):
        collect_code(project, changed_since="nope")
    with pytest.raises(ValueError):
        collect_code(project, changed_since="--output=/tmp/x")
    # Nothing changed is not a failure: the build goes on, and nothing is sent.
    _, seen = api(monkeypatch)
    assert cli.main(["engineer", "review", str(project), "--changed-since", "feature"]) == 0
    assert seen == []


def test_review_waits_prints_the_risks_and_fails_the_build(project, monkeypatch, capsys):
    git(project, "init", "-q")
    git(project, "remote", "add", "origin", "https://user:token@github.com/acme/shop.git")
    _, seen = api(monkeypatch, REVIEW, {**REVIEW, "status": "working"},
                  {**REVIEW, "status": "done", "summary": "Start with refunds.", "risks": [RISK],
                   "closed": ["Passwords use MD5"]})
    assert cli.main(["engineer", "review", str(project)]) == cli.EXIT_FINDINGS
    method, path, body = seen[0]
    assert (method, path, body["name"]) == ("POST", "/v1/engineer/code-reviews", "acme/shop")
    assert [f["path"] for f in body["files"]] == ["api/refund.py", "lib/fmt.py"]
    out = capsys.readouterr().out
    assert "Start with refunds." in out and "api/refund.py:3" in out and "Check the owner." in out
    assert "fixed since last time: Passwords use MD5" in out


def test_a_lower_risk_passes_and_a_failed_review_does_not(project, monkeypatch):
    done = {**REVIEW, "status": "done", "risks": [{**RISK, "severity": "medium"}]}
    api(monkeypatch, REVIEW, done)
    assert cli.main(["engineer", "review", str(project)]) == 0
    api(monkeypatch, REVIEW, done)
    assert cli.main(["engineer", "review", str(project), "--fail-on", "medium"]) == cli.EXIT_FINDINGS
    api(monkeypatch, REVIEW, {**REVIEW, "status": "failed", "summary": "The AI service is busy."})
    assert cli.main(["engineer", "review", str(project)]) == cli.EXIT_ERROR


def test_ask_jobs_and_status(monkeypatch, capsys):
    job = {"id": "j", "title": "Review refunds", "source": "you", "schedule": "once", "status": "done",
           "result": "Refunds are safe."}
    _, seen = api(monkeypatch, {"reply": "On it.", "jobs": [job]}, [job],
                  {"eligible": True, "hired": True, "status": "active", "waiting": 1,
                   "projects": [{"host": "shop.com", "covered": True}]},
                  [{"title": "Merge the fix?", "needs": "approval"}, {"title": "Connect GitHub", "needs": "setup"}])
    assert cli.main(["engineer", "ask", "is", "our", "refund", "flow", "safe?"]) == 0
    assert seen[0] == ("POST", "/v1/engineer/messages", {"text": "is our refund flow safe?"})
    assert cli.main(["engineer", "jobs"]) == 0
    assert cli.main(["engineer", "status"]) == 0
    out = capsys.readouterr().out
    assert "On it." in out and "Refunds are safe." in out
    assert "looking after shop.com" in out and "Merge the fix?" in out and "Connect GitHub" not in out


def test_an_app_is_handed_over_and_followed(monkeypatch, capsys):
    summary = {"id": "a1", "app": "shop.acme.com", "title": "Find and fix what is wrong with shop.acme.com",
               "status": "waiting", "note": "A fix is ready. It needs your yes.", "found": 1, "proven": 0}
    detail = {**summary, "events": [], "report": "", "problems": [{
        "title": "Anyone can read any order", "severity": "high", "order": 1, "state": "waiting", "proof": "",
        "note": "", "why_this_order": "High, and proven: the attack worked."}]}
    value = {"resolved": 2, "median_hours_to_fix": 1.5, "hours_saved": 14.0}
    _, seen = api(monkeypatch, detail, [summary], detail, [], value)
    assert cli.main(["engineer", "assign", "shop.acme.com", "Friday"]) == 0
    assert seen[0] == ("POST", "/v1/engineer/assignments", {"app": "shop.acme.com", "instruction": "Friday"})
    assert cli.main(["engineer", "assignment"]) == 0
    assert seen[2][1] == "/v1/engineer/assignments/a1"
    assert cli.main(["engineer", "assignment"]) == 0
    assert cli.main(["engineer", "value"]) == 0
    out = capsys.readouterr().out
    for said in ("0 of 1 proven fixed", "needs your yes", "1. [HIGH] Anyone can read any order: waiting",
                 "No assignments yet.", "2 problems proven fixed, typically 1.5 h", "About 14 hours saved. An estimate"):
        assert said in out, out


def test_risks_can_gate_a_deploy(monkeypatch):
    api(monkeypatch, [RISK, {**RISK, "status": "accepted"}])
    assert cli.main(["engineer", "risks", "--fail-on", "high"]) == cli.EXIT_FINDINGS
    api(monkeypatch, [{**RISK, "status": "fixed"}])
    assert cli.main(["engineer", "risks", "--fail-on", "low"]) == 0


def test_deployed_names_the_app(monkeypatch, capsys):
    state = {"projects": [{"id": "e1", "host": "shop.com", "covered": True}]}
    api(monkeypatch, {"queued": ["e1"]}, state, {"queued": []}, state)
    assert cli.main(["engineer", "deployed", "--host", "shop.com"]) == 0
    assert cli.main(["engineer", "deployed", "--host", "other.com"]) == 0
    out = capsys.readouterr().out
    assert "It will test: shop.com" in out and "does not cover that app" in out


def test_may_use_and_events(monkeypatch):
    client, seen = api(monkeypatch, {"allowed": False, "restricted": True, "reason": "no"}, {"accepted": 1})
    assert client.engineer.may_use("sam@acme.com", "payroll") is False
    client.engineer.send_events([{"action": "customers_exported", "actor": "sam@acme.com"}])
    assert seen[0][2] == {"who": "sam@acme.com", "resource": "payroll"}
    assert seen[1][1] == "/v1/secops/events" and isinstance(seen[1][2], list)


def test_an_api_refusal_is_a_sentence(monkeypatch, capsys):
    api(monkeypatch, httpx.Response(402, json={"detail": "The AI Security Engineer comes with Startup."}))
    assert cli.main(["engineer", "ask", "hi"]) == cli.EXIT_ERROR
    assert "comes with Startup" in capsys.readouterr().err
