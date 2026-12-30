# Description — Evidence Hotline

## What it does

Evidence Hotline is a judge-dialable voice agent that turns tamper-evident telemetry verdicts into plain spoken English. Callers ask whether a cryptographic evidence cycle is clean, trigger a single-leaf tamper on synthetic fixtures, hear exactly which integrity check failed and why, and can escalate a kill-switch incident — **only after giving explicit spoken confirmation**.

The demo's central moment is the trust-boundary "aha": after a single leaf hash is edited locally, the host console still reports `status=OK (clean)`, while the untouched off-host AttestKit anchor drops the integrity score from **100 / PASS to 58 / FAIL**, naming `merkle-root` and `head-hash-chain` as the failed checks. The agent explains both failures without jargon: one line of evidence was changed after anchoring, so the recomputed Merkle root no longer matches the anchor and this cycle no longer chains to the previous cycle's head hash. It also states honestly what AttestKit does *not* prove (that the host was clean before writing, or that a canary fired if no telemetry was generated).

## Audience

- **Judges and security practitioners** who want to *hear* a cryptographic trust boundary rather than read a dashboard — accessibility is the point: a phone call makes integrity verdicts available to anyone, anywhere, without a browser or AWS console.
- **Incident responders and auditors** who need spoken, reproducible verdicts and a deliberate human confirmation step before irreversible containment actions.
- **Evidence / compliance teams** mapping controls such as SOC 2 CC7.2, NIST SP 800-53 AU-9, and ISO/IEC 27001:2022 A.8.15 to anchored telemetry.

## How it uses Twilio

- An inbound call to a **Twilio phone number** hits the `/twiml` webhook, which validates `X-Twilio-Signature` and returns TwiML `<Connect><ConversationRelay>` with a welcome greeting, interruptible speech, and DTMF detection.
- **Twilio Conversation Relay / Agent Connect** handles speech-to-text and text-to-speech over a persistent **WebSocket** to our FastAPI bridge (`/ws/conversation-relay`). Twilio sends `setup`, `prompt` (final/interim transcripts), `dtmf`, and `hangup` messages; the app sends `{"type":"text","last":true}` spoken responses with `preemptible=true`.
- A **Media Streams** path (`/twiml/media-streams`, `/ws/media-streams`) is also implemented for Twilio trial accounts and custom STT/TTS pipelines, exchanging 8 kHz μ-law base64 `media` frames through the same session state machine.
- Twilio credentials (`TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`) and optional `OPENAI_API_KEY` / `BEDROCK_*` speech polish are read **from environment variables only**; an offline `?mode=sim` / `python3 simulate.py` path runs the entire judge script with zero credentials.

## Safety and honesty

Intent routing and the irreversible-action consent gate are **deterministic Python**, not LLM prompts. "Kill switch" always asks for explicit spoken confirmation; a bare "yes" or any refusal or topic change results in **no action**. All fixtures are synthetic, no live AWS state is read, and the offline default never invokes a production kill switch.

## Links and artifacts

- Public GitHub repository with root MIT `LICENSE` (set repo About to MIT)
- Public YouTube demo `<3:00` opening with a live call in the first 10-15 seconds (`DEMO-SCRIPT.md`)
- `ARCHITECTURE.md` for topology, protocol details, and threat model
- Free judge access via the Twilio number until judging ends; request the $25 Conversation Relay promo by **Jan 22 2027 12:00 PM PT** (Conversation Relay is unavailable on trial accounts)
