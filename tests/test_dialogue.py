from __future__ import annotations

from evidence_hotline.dialogue import HotlineSession, Turn


def _escalation_count(session: HotlineSession) -> int:
    return len(session.escalation_events)


def test_kill_switch_request_only_asks_for_confirmation() -> None:
    session = HotlineSession()
    turn = session.handle("kill switch")
    assert turn.action == "kill_switch_confirmation_requested"
    assert turn.pending_confirmation == "kill_switch"
    assert "explicit spoken confirmation" in turn.speech
    assert _escalation_count(session) == 0
    assert session.escalation_events == []


def test_refusal_produces_no_action() -> None:
    session = HotlineSession()
    session.handle("trigger test alarm")
    request = session.handle("kill switch")
    assert request.pending_confirmation == "kill_switch"
    refusal = session.handle("no, cancel")
    assert refusal.action == "kill_switch_refused"
    assert refusal.pending_confirmation is None
    assert "No action taken" in refusal.speech
    assert _escalation_count(session) == 0
    assert session.refusal_count == 1


def test_bare_yes_is_rejected_and_clears_pending() -> None:
    session = HotlineSession()
    session.handle("kill switch")
    weak = session.handle("yes")
    assert weak.action is None
    assert weak.confirmation_cleared is True
    assert session.pending_action is None
    assert _escalation_count(session) == 0


def test_explicit_spoken_confirmation_escalates() -> None:
    session = HotlineSession()
    session.handle("trigger test alarm")
    session.handle("kill switch")
    confirmed = session.handle("yes, I confirm the kill switch")
    assert confirmed.action == "kill_switch_escalated"
    assert confirmed.pending_confirmation is None
    assert confirmed.escalation is not None
    assert confirmed.escalation["event_id"].startswith("ESH-")
    assert confirmed.escalation["mode"] == "sim"
    assert confirmed.verdict is not None and confirmed.verdict["score"] == 58
    assert _escalation_count(session) == 1


def test_unrelated_utterance_clears_pending_confirmation() -> None:
    session = HotlineSession()
    session.handle("kill switch")
    other: Turn = session.handle("verify cycle")
    assert other.confirmation_cleared is True
    assert session.pending_action is None
    follow_up = session.handle("yes, I confirm the kill switch")
    assert follow_up.action == "kill_switch_confirmation_requested"
    assert _escalation_count(session) == 0
