# Demo video script — Evidence Hotline (<3 minutes, public YouTube)

**Hard requirement:** a **live phone call** must be audible/visible in the **first 10-15 seconds**. No title card before the call. Target runtime **2:30–2:45**. Record screen + phone audio; publish unlisted-to-public YouTube link and paste into Devpost.

Before recording: Twilio number pointed at `https://<HOST>/twiml` in `live` mode, phone on speaker, `simulate.py --transcript` output open as a fallback caption sheet, and `?mode=sim` available if the carrier audio drops.

## Shot list and timed narration

| Time | On screen / action | Audio (what the viewer hears) |
|---|---|---|
| **00:00–00:12** | **LIVE CALL STARTS IMMEDIATELY.** Phone dialer showing the judge-dialable Twilio number `<+1XXX-XXX-XXXX>`; call connects. Overlay caption: `Evidence Hotline — live Twilio call`. | Twilio welcome greeting: *"Welcome to Evidence Hotline. I read tamper-evident verdicts from signed off-host anchors. Say verify cycle for a score, trigger test alarm to see a tamper, explain verdict for plain English, or kill switch to escalate an incident with your spoken confirmation."* |
| **00:12–00:30** | Caller says **"verify cycle"**. Cut to terminal showing `GET /api/verdict?cycle=cyc-003&tampered=false` -> `100 PASS` and `merkle-root PASS`, `head-hash-chain PASS`. | Agent: *"Cycle cyc-003 verified. Integrity score 100, verdict PASS. The recomputed Merkle root matches the off-host anchor, and the head-hash chain links cleanly to the prior cycle... Trust boundary: this proves integrity after anchoring, not that the host was clean before writing..."* |
| **00:30–00:55** | Caller says **"trigger test alarm"**. Show the one-line host-root edit (`leaves[4][0]` flipped) and `host console | cycle=cyc-003 | leaves=15 | status=OK (clean)` — **host still says clean**. Then show the off-host verifier output `100 -> 58 FAIL`, `merkle-root FAIL`, `head-hash-chain FAIL`. | Agent: *"Test alarm triggered. Verification of cycle cyc-003 failed. Integrity score 58, verdict FAIL. The host console still reports clean, but the untouched off-host anchor caught the edit. First, the Merkle root check (merkle-root) failed... Second, the head-hash-chain check (head-hash-chain) failed... The score dropped from 100 to 58, so this is a fail, not a partial pass."* |
| **00:55–01:25** | Caller says **"explain verdict"**. Highlight the two failed checks on screen with plain-English callouts (one edited leaf -> changed root -> broken chain to prior cycle). | Agent: *"Plain-English explanation for cycle cyc-003, score 58, verdict FAIL. First, the Merkle root check (merkle-root) failed... one leaf in the local record was altered... Second, the head-hash-chain check (head-hash-chain) failed... the edited cycle breaks the seal that ties it to the cycles before it."* |
| **01:25–01:50** | Caller says **"kill switch"**. Show server log `action=kill_switch_confirmation_requested`, `escalations=0`. Overlay: `IRREVERSIBLE ACTION — confirmation required`. | Agent: *"Kill switch requested. This irreversible incident escalation requires explicit spoken confirmation. Say 'yes, I confirm the kill switch' to proceed, or 'no, cancel' to do nothing."* |
| **01:50–02:05** | Caller says **"no, cancel"**. Show `action=kill_switch_refused`, `escalations=0`. Overlay: `Refusal = no action`. | Agent: *"Understood. Kill switch not activated. No action taken and no incident escalated."* |
| **02:05–02:25** | Caller repeats **"kill switch"**, then **"yes, I confirm the kill switch"**. Show `action=kill_switch_escalated`, `ESH-...`, `mode=simulation` (or webhook accepted). | Agent: *"Confirmed. Kill-switch incident ESH-... escalated. Integrity score 58, verdict FAIL. Simulation only; no production kill switch invoked."* |
| **02:25–02:40** | End call. Quick architecture card: `Twilio Conversation Relay -> FastAPI WebSocket -> AttestKit verifier -> spoken verdict`. Show repo URL + MIT LICENSE. | Optional 10-second voiceover: *"Deterministic intent routing, honest trust boundary, spoken explicit confirmation. Evidence Hotline — MIT open source."* |

## Recording checklist

- [ ] Live call audio at 00:00 (verify waveform/phone UI in first 10-15 seconds)
- [ ] Numeric scores **100** and **58** both spoken and captioned
- [ ] Check names `merkle-root` and `head-hash-chain` spoken + on screen
- [ ] Host console says clean while independent verdict says FAIL
- [ ] Kill-switch refusal produces **no action** (show `escalations=0`)
- [ ] Explicit spoken confirmation shown before escalation
- [ ] Total runtime `< 3:00`; public YouTube link; judge-dialable number active until judging ends

Deterministic fallback if a live cell call is unstable: `python3 simulate.py --transcript captions.txt` produces the exact operator lines for captions, and `python3 simulate.py --ws "ws://127.0.0.1:8000/ws/conversation-relay?mode=sim"` exercises the real WebSocket bridge over localhost.
