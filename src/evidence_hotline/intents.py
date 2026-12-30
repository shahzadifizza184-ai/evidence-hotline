"""Deterministic spoken-intent routing and explicit-confirmation gate.

Every rule is pure and auditable: no LLM is involved in deciding whether an
irreversible action may proceed. Refusals and ambiguous utterances fail closed.
"""

from __future__ import annotations

import re
from enum import Enum

_WORD = lambda pattern: re.compile(r"(?<![a-z0-9])" + pattern + r"(?![a-z0-9])", re.I)

_REFUSAL_RE = _WORD(
    r"(no|nope|never|cancel|abort|decline|stop|don't|do not|not|"
    r"never mind|hold off|stand down|negative|veto)"
)
_AFFIRMATIVE_RE = _WORD(
    r"(yes|yeah|yep|yup|affirmative|confirm|confirmed|confirmation|"
    r"approve|approved|authorize|authorized|proceed|go ahead|do it|execute)"
)
_EXPLICIT_CONTEXT_RE = _WORD(r"(confirm|confirmed|confirmation|kill\s*-?\s*switch)")
_KILL_SWITCH_RE = _WORD(
    r"(kill\s*-?\s*switch|shut\s+(it|everything|the\s+system)\s+down|"
    r"activate\s+(the\s+)?switch)"
)
_TEST_ALARM_RE = re.compile(
    r"(?:\b(?:trigger|run|fire|simulate|start|raise|create|send)\b.*"
    r"\b(?:test\s+alarm|tamper|incident|alarm)\b)|\btest\s+alarm\b|\btamper\b",
    re.I,
)
_EXPLAIN_RE = _WORD(
    r"(explain|why|what\s+failed|which\s+check|plain\s+english|"
    r"merkle|head\s*-?\s*hash|how\s+did|tell\s+me\s+about|elaborate)"
)
_VERIFY_RE = _WORD(
    r"(verify|check|score|status|verdict|cycle|integrity|audit|read|result)"
)
_HELP_RE = _WORD(r"(help|commands|options|what\s+can\s+you\s+do)")


class Intent(str, Enum):
    VERIFY_CYCLE = "verify_cycle"
    EXPLAIN_VERDICT = "explain_verdict"
    TRIGGER_TEST_ALARM = "trigger_test_alarm"
    KILL_SWITCH = "kill_switch"
    CONFIRM_KILL_SWITCH = "confirm_kill_switch"
    REFUSE = "refuse"
    HELP = "help"
    UNKNOWN = "unknown"


def normalize(utterance: str) -> str:
    return re.sub(r"\s+", " ", (utterance or "").strip().lower())


def is_refusal(utterance: str) -> bool:
    return bool(_REFUSAL_RE.search(normalize(utterance)))


def is_explicit_confirmation(utterance: str, action: str = "kill_switch") -> bool:
    """Require an affirmative AND explicit confirmation context.

    A bare "yes" or "okay" is NOT sufficient for an irreversible action.
    Accepts examples: "yes, I confirm the kill switch", "confirm kill switch",
    "affirmative, confirm", "yes, proceed with the kill switch".
    Refusals always win, even if they contain an affirmative word.
    """
    if action != "kill_switch":
        return False
    text = normalize(utterance)
    if not text or is_refusal(text):
        return False
    return bool(_AFFIRMATIVE_RE.search(text) and _EXPLICIT_CONTEXT_RE.search(text))


def classify_intent(utterance: str, *, pending_confirmation: str | None = None) -> Intent:
    """Classify a spoken utterance with a fail-closed confirmation gate."""
    text = normalize(utterance)
    if not text:
        return Intent.UNKNOWN

    if pending_confirmation == "kill_switch":
        if is_refusal(text):
            return Intent.REFUSE
        if is_explicit_confirmation(text):
            return Intent.CONFIRM_KILL_SWITCH

    if _HELP_RE.search(text) and not _VERIFY_RE.search(text):
        return Intent.HELP

    # "Explain the kill switch" asks for information, not escalation.
    if _EXPLAIN_RE.search(text) and not _TEST_ALARM_RE.search(text):
        return Intent.EXPLAIN_VERDICT

    if _KILL_SWITCH_RE.search(text):
        return Intent.KILL_SWITCH

    if _TEST_ALARM_RE.search(text):
        return Intent.TRIGGER_TEST_ALARM

    if is_refusal(text) and not _VERIFY_RE.search(text):
        return Intent.REFUSE

    if _VERIFY_RE.search(text):
        return Intent.VERIFY_CYCLE

    return Intent.UNKNOWN
