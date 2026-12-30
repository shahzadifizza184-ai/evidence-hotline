"""Stateful voice-call dialogue with an explicit kill-switch confirmation gate."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from .intents import Intent, classify_intent, is_explicit_confirmation, is_refusal
from .verifier import (
    DEFAULT_CYCLE,
    FIXTURES_DIR,
    compute_verdict,
    explain_failed_checks,
    narrate_verdict,
)

CONFIRMATION_PROMPT = (
    "Kill switch requested. This irreversible incident escalation requires explicit "
    "spoken confirmation. Say 'yes, I confirm the kill switch' to proceed, or "
    "'no, cancel' to do nothing."
)

REFUSAL_SPOKEN = (
    "Understood. Kill switch not activated. No action taken and no incident escalated."
)

HELP_SPOKEN = (
    "You can say: verify cycle, for the current integrity score; trigger test alarm, "
    "to tamper with a synthetic leaf; explain verdict, for plain English on failed "
    "checks; or kill switch, to start explicit confirmation before escalation."
)


class Escalator(Protocol):
    def escalate(self, event: dict[str, Any]) -> dict[str, Any]: ...


class SimulationEscalator:
    """Offline-only escalator: records intent, never contacts AWS or Twilio."""

    def __init__(self, mode: str = "sim") -> None:
        self.mode = mode

    def escalate(self, event: dict[str, Any]) -> dict[str, Any]:
        return {
            "event_id": "ESH-" + uuid.uuid4().hex[:8].upper(),
            "mode": self.mode,
            "delivered": False,
            "detail": "simulation only; no production kill switch invoked",
            "event": event,
        }


class WebhookEscalator:
    """Optional live escalator; only used when HOTLINE_ESCALATION_WEBHOOK_URL is set."""

    def __init__(self, url: str, mode: str = "live") -> None:
        self.url = url
        self.mode = mode

    def escalate(self, event: dict[str, Any]) -> dict[str, Any]:
        import urllib.error
        import urllib.request

        req = urllib.request.Request(
            self.url,
            data=json.dumps(event).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return {
                    "event_id": "ESH-" + uuid.uuid4().hex[:8].upper(),
                    "mode": self.mode,
                    "delivered": True,
                    "status": resp.status,
                    "detail": "escalation webhook accepted",
                    "event": event,
                }
        except (urllib.error.URLError, OSError) as exc:
            return {
                "event_id": "ESH-" + uuid.uuid4().hex[:8].upper(),
                "mode": self.mode,
                "delivered": False,
                "detail": f"escalation webhook failed: {type(exc).__name__}",
                "event": event,
            }


@dataclass
class Turn:
    intent: str
    speech: str
    pending_confirmation: str | None = None
    action: str | None = None
    verdict: dict[str, Any] | None = None
    escalation: dict[str, Any] | None = None
    confirmation_cleared: bool = False


@dataclass
class HotlineSession:
    """One caller's call state: tamper flag, last verdict, pending confirmation."""

    cycle: str = DEFAULT_CYCLE
    fixtures_dir: Path | str = FIXTURES_DIR
    escalator: Escalator = field(default_factory=SimulationEscalator)
    tampered: bool = False
    pending_action: str | None = None
    last_verdict: dict[str, Any] | None = None
    escalation_events: list[dict[str, Any]] = field(default_factory=list)
    refusal_count: int = 0
    confirmation_requests: int = 0

    def current_verdict(self) -> dict[str, Any]:
        verdict = compute_verdict(
            self.cycle, tampered=self.tampered, fixtures_dir=self.fixtures_dir
        )
        self.last_verdict = verdict
        return verdict

    def handle(self, utterance: str) -> Turn:
        """Process one spoken turn; never escalates without explicit confirmation."""
        cleared = False
        if self.pending_action == "kill_switch":
            if is_explicit_confirmation(utterance):
                self.pending_action = None
                return self._execute_kill_switch()
            if is_refusal(utterance):
                self.pending_action = None
                self.refusal_count += 1
                return Turn(
                    intent=Intent.REFUSE.value,
                    speech=REFUSAL_SPOKEN,
                    action="kill_switch_refused",
                    confirmation_cleared=True,
                )
            # Fail closed: any unrelated utterance cancels pending confirmation.
            self.pending_action = None
            cleared = True

        intent = classify_intent(utterance, pending_confirmation=None)
        prefix = "Pending kill-switch confirmation cleared. " if cleared else ""

        if intent == Intent.CONFIRM_KILL_SWITCH:
            return self._execute_kill_switch(prefix=prefix)
        if intent == Intent.REFUSE:
            self.refusal_count += 1
            return Turn(
                intent=intent.value,
                speech=prefix + REFUSAL_SPOKEN,
                action="kill_switch_refused" if cleared else None,
                confirmation_cleared=cleared,
            )
        if intent == Intent.VERIFY_CYCLE:
            verdict = self.current_verdict()
            return Turn(
                intent=intent.value,
                speech=prefix + narrate_verdict(verdict),
                verdict=verdict,
                confirmation_cleared=cleared,
            )
        if intent == Intent.TRIGGER_TEST_ALARM:
            self.tampered = True
            verdict = self.current_verdict()
            speech = (
                prefix
                + "Test alarm triggered. "
                + narrate_verdict(verdict)
                + " Say 'explain verdict' for plain English, or 'kill switch' to "
                "escalate with confirmation."
            )
            return Turn(
                intent=intent.value,
                speech=speech,
                verdict=verdict,
                action="test_alarm_triggered",
                confirmation_cleared=cleared,
            )
        if intent == Intent.EXPLAIN_VERDICT:
            verdict = self.last_verdict or self.current_verdict()
            speech = (
                prefix
                + f"Plain-English explanation for cycle {verdict['cycle']}, "
                + f"score {verdict['score']}, verdict {verdict['verdict']}. "
                + explain_failed_checks(verdict)
                + " "
                + verdict["trust_boundary"]
            )
            return Turn(
                intent=intent.value,
                speech=speech,
                verdict=verdict,
                confirmation_cleared=cleared,
            )
        if intent == Intent.KILL_SWITCH:
            self.pending_action = "kill_switch"
            self.confirmation_requests += 1
            return Turn(
                intent=intent.value,
                speech=prefix + CONFIRMATION_PROMPT,
                pending_confirmation="kill_switch",
                action="kill_switch_confirmation_requested",
                confirmation_cleared=cleared,
            )
        if intent == Intent.HELP:
            return Turn(
                intent=intent.value,
                speech=prefix + HELP_SPOKEN,
                confirmation_cleared=cleared,
            )
        return Turn(
            intent=intent.value,
            speech=prefix
            + "I did not catch an Evidence Hotline command. Say 'verify cycle', "
            "'trigger test alarm', 'explain verdict', or 'kill switch'.",
            confirmation_cleared=cleared,
        )

    def _execute_kill_switch(self, prefix: str = "") -> Turn:
        verdict = self.last_verdict or self.current_verdict()
        event = {
            "cycle": self.cycle,
            "score": verdict["score"],
            "verdict": verdict["verdict"],
            "failed_checks": verdict["failed_checks"],
            "reason": "spoken explicit confirmation received",
            "fixtures": "synthetic",
        }
        escalation = self.escalator.escalate(event)
        self.escalation_events.append(escalation)
        speech = (
            prefix
            + "Confirmed. Kill-switch incident "
            + escalation["event_id"]
            + " escalated. Integrity score "
            + str(verdict["score"])
            + ", verdict "
            + verdict["verdict"]
            + ". "
            + escalation["detail"]
            + "."
        )
        return Turn(
            intent=Intent.CONFIRM_KILL_SWITCH.value,
            speech=speech,
            action="kill_switch_escalated",
            escalation=escalation,
            verdict=verdict,
        )
