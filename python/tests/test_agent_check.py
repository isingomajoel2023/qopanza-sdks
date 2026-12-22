"""`qopanza agent check`: each setup mistake names its own fix."""

import base64
import time

import pytest

from qopanza import agent as agent_module
from qopanza import cli
from qopanza.client import QopanzaAPIError

GOOD_KEY = base64.b64encode(b"\0" * 4032).decode()


def _run(monkeypatch, capsys, **env) -> tuple[int, str]:
    for name in ("QOPANZA_AGENT_ID", "QOPANZA_AGENT_KEY", "QOPANZA_BASE_URL", "QOPANZA_ATTESTATION_PLATFORM"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    code = cli.main(["agent", "check"])
    return code, capsys.readouterr().out


@pytest.fixture
def signs(monkeypatch):
    monkeypatch.setattr(agent_module, "_liboqs_signer", lambda key: (lambda message: b"sig"))


def test_a_missing_id_says_where_to_copy_it(monkeypatch, capsys):
    code, out = _run(monkeypatch, capsys, QOPANZA_AGENT_KEY=GOOD_KEY)
    assert code == 1 and "QOPANZA_AGENT_ID is not set" in out and "Copy ID" in out


def test_a_missing_key_says_it_was_shown_once(monkeypatch, capsys):
    code, out = _run(monkeypatch, capsys, QOPANZA_AGENT_ID="a1")
    assert code == 1 and "QOPANZA_AGENT_KEY is not set" in out and "shown once" in out


def test_a_key_cut_off_while_copying_is_caught(monkeypatch, capsys):
    code, out = _run(monkeypatch, capsys, QOPANZA_AGENT_ID="a1", QOPANZA_AGENT_KEY=GOOD_KEY[:3000])
    assert code == 1 and "an ML-DSA-65 private key is 4032" in out and "cut off" in out


def test_a_key_that_is_not_base64_is_caught(monkeypatch, capsys):
    code, out = _run(monkeypatch, capsys, QOPANZA_AGENT_ID="a1", QOPANZA_AGENT_KEY="not a key!")
    assert code == 1 and "not valid base64" in out


def test_no_native_library_says_how_to_install_it(monkeypatch, capsys):
    def missing(key):
        raise agent_module.AgentConfigError(agent_module._MISSING_LIBOQS)

    monkeypatch.setattr(agent_module, "_liboqs_signer", missing)
    code, out = _run(monkeypatch, capsys, QOPANZA_AGENT_ID="a1", QOPANZA_AGENT_KEY=GOOD_KEY)
    assert code == 1 and "pip install 'qopanza[agent]'" in out and "cmake" in out
    # Never points at something that does not exist.
    assert "base image" not in out


def test_a_refused_sign_in_shows_the_reason(monkeypatch, capsys, signs):
    def refuse(self):
        raise QopanzaAPIError(401, "Credential exchange not accepted. Check QOPANZA_AGENT_ID and QOPANZA_AGENT_KEY")

    monkeypatch.setattr(agent_module.QopanzaAgent, "credential", refuse)
    code, out = _run(monkeypatch, capsys, QOPANZA_AGENT_ID="a1", QOPANZA_AGENT_KEY=GOOD_KEY)
    assert code == 1 and "refused the sign-in (401)" in out and "QOPANZA_AGENT_ID" in out


def test_a_working_setup_signs_in_and_says_so(monkeypatch, capsys, signs):
    def sign_in(self):
        self._token, self._expires_at = "qak_1", time.time() + 900
        return self._token

    monkeypatch.setattr(agent_module.QopanzaAgent, "credential", sign_in)
    code, out = _run(monkeypatch, capsys, QOPANZA_AGENT_ID="a1", QOPANZA_AGENT_KEY=GOOD_KEY,
                     QOPANZA_BASE_URL="https://api.test")
    assert code == 0 and out.count("[ok]") == 4 and "Signed in to https://api.test" in out
