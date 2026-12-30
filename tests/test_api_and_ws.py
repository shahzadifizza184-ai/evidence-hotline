from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import app as hotline_app
from evidence_hotline.config import Settings
from evidence_hotline.twilio_bridge import (
    ConversationRelayBridge,
    build_twiml,
    validate_twilio_signature,
)
from evidence_hotline.dialogue import HotlineSession


@pytest.fixture()
def client() -> TestClient:
    hotline_app._sessions.clear()
    with TestClient(hotline_app.app) as tc:
        yield tc
    hotline_app._sessions.clear()


def test_health_and_verdict_endpoint(client: TestClient) -> None:
    assert client.get("/health").json()["status"] == "ok"
    clean = client.get("/api/verdict?cycle=cyc-003&tampered=false").json()
    tampered = client.post("/api/verdict", json={"cycle": "cyc-003", "tampered": True}).json()
    assert (clean["score"], clean["verdict"]) == (100, "PASS")
    assert (tampered["score"], tampered["verdict"]) == (58, "FAIL")
    assert "58" in tampered["speech"]


def test_api_turn_enforces_refusal_and_confirmation(client: TestClient) -> None:
    body = {"utterance": "kill switch", "session_id": "judge-refusal"}
    req = client.post("/api/turn", json=body).json()
    assert req["action"] == "kill_switch_confirmation_requested"
    refusal = client.post(
        "/api/turn", json={"utterance": "no, cancel", "session_id": "judge-refusal"}
    ).json()
    assert refusal["action"] == "kill_switch_refused"
    assert refusal["session"]["escalations"] == 0


def test_twiml_contains_conversation_relay_url(client: TestClient) -> None:
    resp = client.get("/twiml?mode=sim")
    assert resp.status_code == 200
    assert "ConversationRelay" in resp.text
    assert "/ws/conversation-relay?mode=sim" in resp.text


def test_websocket_sim_flow(client: TestClient) -> None:
    with client.websocket_connect("/ws/conversation-relay?mode=sim") as ws:
        ws.send_json({"type": "setup", "callSid": "CA123"})
        ws.send_json({"type": "prompt", "voicePrompt": "verify cycle", "last": True})
        clean = ws.receive_json()
        assert clean["type"] == "text" and clean["last"] is True and "100" in clean["text"]
        ws.send_json({"type": "prompt", "voicePrompt": "trigger test alarm", "last": True})
        alarm = ws.receive_json()
        assert "58" in alarm["text"] and "merkle-root" in alarm["text"]
        ws.send_json({"type": "prompt", "voicePrompt": "kill switch", "last": True})
        gate = ws.receive_json()
        assert "explicit spoken confirmation" in gate["text"]
        ws.send_json({"type": "prompt", "voicePrompt": "no, cancel", "last": True})
        refusal = ws.receive_json()
        assert "No action taken" in refusal["text"]


def test_conversation_relay_bridge_interim_dtmf_and_hangup() -> None:
    settings = Settings()
    bridge = ConversationRelayBridge(HotlineSession(), settings)
    assert bridge.handle_message({"type": "setup", "callSid": "CA9"}) == []
    assert bridge.handle_message({"type": "prompt", "voicePrompt": "verify", "last": False}) == []
    dtmf = bridge.handle_message({"type": "dtmf", "dtmfTone": "1"})
    assert "100" in dtmf[0]["text"] and dtmf[0]["last"] is True
    bridge.handle_message({"type": "hangup"})
    assert bridge.closed is True


def test_twilio_signature_validation() -> None:
    token = "test-token-not-a-real-secret"
    url = "https://example.test/twiml"
    params = {"From": "+15550001111", "To": "+15550002222"}
    import base64
    import hashlib
    import hmac

    message = url + "".join(k + v for k, v in sorted(params.items()))
    sig = base64.b64encode(hmac.new(token.encode(), message.encode(), hashlib.sha1).digest()).decode()
    assert validate_twilio_signature(url, params, sig, token) is True
    assert validate_twilio_signature(url, params, "bad", token) is False
    assert build_twiml("https://example.test", mode="live", welcome_greeting="Hi").startswith("<?xml")
