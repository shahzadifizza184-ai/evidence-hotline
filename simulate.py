"""Deterministic, zero-credential offline caller simulation.

Usage:
    python3 simulate.py                 # full scripted judge call (~60 s spoken)
    python3 simulate.py --script refusal # refusal-only kill-switch gate check
    python3 simulate.py --script interactive
    python3 simulate.py --ws ws://127.0.0.1:8000/ws/conversation-relay?mode=sim
    python3 simulate.py --transcript captions.txt
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from evidence_hotline.dialogue import HotlineSession

DEMO_SCRIPT = [
    "verify cycle",
    "trigger test alarm",
    "explain verdict",
    "kill switch",
    "no, cancel",
    "kill switch",
    "yes, I confirm the kill switch",
]

REFUSAL_SCRIPT = [
    "trigger test alarm",
    "kill switch",
    "no, do not activate it",
    "verify cycle",
]


def run_in_process(script: list[str]) -> list[dict[str, object]]:
    session = HotlineSession()
    turns: list[dict[str, object]] = []
    for utterance in script:
        turn = session.handle(utterance)
        turns.append(
            {
                "caller": utterance,
                "intent": turn.intent,
                "action": turn.action,
                "pending_confirmation": turn.pending_confirmation,
                "score": turn.verdict["score"] if turn.verdict else None,
                "verdict": turn.verdict["verdict"] if turn.verdict else None,
                "speech": turn.speech,
                "escalation": turn.escalation,
            }
        )
    return turns


def run_ws(ws_url: str, script: list[str]) -> list[dict[str, object]]:
    import asyncio

    import websockets

    async def _run() -> list[dict[str, object]]:
        turns: list[dict[str, object]] = []
        async with websockets.connect(ws_url) as ws:
            await ws.send(json.dumps({"type": "setup", "callSid": "CA-SIM"}))
            for utterance in script:
                await ws.send(
                    json.dumps({"type": "prompt", "voicePrompt": utterance, "last": True})
                )
                reply = json.loads(await asyncio.wait_for(ws.recv(), timeout=10))
                turns.append(
                    {"caller": utterance, "speech": reply.get("text", ""), "ws_reply": reply}
                )
        return turns

    return asyncio.run(_run())


def print_transcript(turns: list[dict[str, object]]) -> str:
    lines: list[str] = ["EVIDENCE HOTLINE · OFFLINE SIMULATION (SYNTHETIC FIXTURES)", ""]
    for idx, turn in enumerate(turns, start=1):
        lines.append(f"[{idx:02d}] CALLER: {turn['caller']}")
        lines.append(f"     INTENT: {turn.get('intent', 'ws')} | ACTION: {turn.get('action')}")
        lines.append(f"     AGENT : {turn['speech']}")
        lines.append("")
    text = "\n".join(lines)
    print(text)
    return text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evidence Hotline offline simulation.")
    parser.add_argument("--script", choices=["demo", "refusal", "interactive"], default="demo")
    parser.add_argument("--ws", default="", help="Drive a running WebSocket bridge instead of in-process.")
    parser.add_argument("--transcript", default="", help="Write the spoken transcript to PATH.")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON turns.")
    args = parser.parse_args(argv)

    if args.script == "interactive" and not args.ws:
        session = HotlineSession()
        print("Evidence Hotline simulation. Type a phrase, or 'quit' to exit.\n")
        while True:
            try:
                utterance = input("CALLER> ").strip()
            except (EOFError, KeyboardInterrupt):
                break
            if not utterance or utterance.lower() in {"quit", "exit"}:
                break
            turn = session.handle(utterance)
            print(f"AGENT> {turn.speech}\n")
        return 0

    script = REFUSAL_SCRIPT if args.script == "refusal" else DEMO_SCRIPT
    turns = run_ws(args.ws, script) if args.ws else run_in_process(script)

    if args.json:
        print(json.dumps(turns, indent=2))
    else:
        text = print_transcript(turns)
        if args.transcript:
            Path(args.transcript).write_text(text + "\n", encoding="utf-8")

    if args.script == "demo" and not args.ws:
        # Prove the core judge-facing claims on every simulation run.
        assert turns[0]["score"] == 100 and turns[0]["verdict"] == "PASS"
        assert turns[1]["score"] == 58 and turns[1]["verdict"] == "FAIL"
        assert turns[3]["pending_confirmation"] == "kill_switch"
        assert turns[3]["action"] == "kill_switch_confirmation_requested"
        assert turns[4]["action"] == "kill_switch_refused"
        assert turns[4]["pending_confirmation"] is None
        assert turns[5]["action"] == "kill_switch_confirmation_requested"
        assert turns[6]["action"] == "kill_switch_escalated"
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
