from __future__ import annotations

import pytest

from evidence_hotline.intents import (
    Intent,
    classify_intent,
    is_explicit_confirmation,
    is_refusal,
)


@pytest.mark.parametrize(
    ("utterance", "expected"),
    [
        ("verify cycle", Intent.VERIFY_CYCLE),
        ("what is the integrity score for cyc-003?", Intent.VERIFY_CYCLE),
        ("trigger test alarm", Intent.TRIGGER_TEST_ALARM),
        ("simulate a tamper on cycle 3", Intent.TRIGGER_TEST_ALARM),
        ("explain verdict", Intent.EXPLAIN_VERDICT),
        ("why did the merkle root fail?", Intent.EXPLAIN_VERDICT),
        ("kill switch", Intent.KILL_SWITCH),
        ("activate the kill-switch now", Intent.KILL_SWITCH),
        ("no, cancel", Intent.REFUSE),
        ("help", Intent.HELP),
        ("hmm what is that", Intent.UNKNOWN),
    ],
)
def test_intent_routing(utterance: str, expected: Intent) -> None:
    assert classify_intent(utterance) == expected


def test_explain_question_does_not_arm_kill_switch() -> None:
    assert classify_intent("explain the kill switch policy") == Intent.EXPLAIN_VERDICT


@pytest.mark.parametrize(
    ("utterance", "expected"),
    [
        ("yes, I confirm the kill switch", True),
        ("confirm kill switch", True),
        ("affirmative, confirm", True),
        ("yes, proceed with the kill switch", True),
        ("yes", False),
        ("okay, go ahead", False),
        ("no, confirm", False),
        ("do not confirm the kill switch", False),
        ("", False),
    ],
)
def test_explicit_confirmation_gate(utterance: str, expected: bool) -> None:
    assert is_explicit_confirmation(utterance) is expected


def test_pending_confirmation_routes_exact_phrases() -> None:
    assert classify_intent("yes", pending_confirmation="kill_switch") == Intent.UNKNOWN
    assert (
        classify_intent("yes, I confirm the kill switch", pending_confirmation="kill_switch")
        == Intent.CONFIRM_KILL_SWITCH
    )
    assert classify_intent("cancel", pending_confirmation="kill_switch") == Intent.REFUSE
    assert is_refusal("abort")
