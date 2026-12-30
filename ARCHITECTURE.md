# Architecture — Evidence Hotline

## Topology

```
 Judge's phone
      |  PSTN / Twilio number (Voice webhook: POST /twiml)
      v
 Twilio Conversation Relay (STT + TTS managed by Twilio; Agent Connect)
      |  wss://<host>/ws/conversation-relay?mode=live|sim
      v
 FastAPI (app.py, uvicorn on App Runner / ECS / local Docker)
   |-- twilio_bridge.py   protocol adapter + X-Twilio-Signature validation
   |-- dialogue.py        HotlineSession state machine (tamper flag, pending confirmation)
   |-- intents.py         deterministic intent router + strict confirmation gate
   |-- verifier.py        local verdict endpoint + plain-English narrator
   |-- attestkit_core.py  MIT vendored AttestKit core.verify() (pure Python)
   |-- fixtures/          9 synthetic sanitized JSON files (cyc-001..cyc-003)
   \-- config.py          Settings.from_env() — environment-only credentials
      |
      +--> optional LLM polish (OPENAI_API_KEY or BEDROCK_*; HOTLINE_LLM_POLISH=1)
      +--> optional escalation webhook (HOTLINE_ESCALATION_WEBHOOK_URL)
```

Trial-account alternative: `/twiml/media-streams` -> `/ws/media-streams` carries 8 kHz μ-law base64 frames (`start`, `media`, `stop`) with optional `HOTLINE_STT_WEBHOOK_URL` / `HOTLINE_TTS_WEBHOOK_URL` adapters feeding the same `HotlineSession`.

## WebSocket protocol handling

**Conversation Relay (primary):**
- Inbound `{"type":"setup","callSid":"CA...","streamSid":"MZ..."}` -> records call ID; TwiML `welcomeGreeting` speaks the intro.
- Inbound `{"type":"prompt","voicePrompt":"...","last":true}` (also accepts `speech`/`transcript`/`utterance`) -> `HotlineSession.handle()` -> outbound `{"type":"text","text":"...","last":true,"voice":"Polly.Amazon","preemptible":true}`. Interim transcripts (`last:false` / `isFinal:false`) are ignored.
- Inbound `{"type":"dtmf","dtmfTone":"1".."4"}` -> mapped to the four spoken commands.
- Inbound `{"type":"hangup"}` -> closes bridge.

**Media Streams (trial/custom STT):**
- Inbound `connected`, `start` (captures `streamSid`), `media` (base64 μ-law), `stop`.
- On each `media` event, optional STT webhook returns `{"transcript": "..."}`; the session's spoken response is converted to a `{"event":"media","streamSid":"...","media":{"payload":"..."}}` frame via an optional TTS webhook (or μ-law silence if none is configured).

TwiML is generated with `xml.sax.saxutils.escape` and `urllib.parse.urlencode`; WebSocket URLs are derived from `HOTLINE_PUBLIC_BASE_URL` or the incoming request host (`https://` -> `wss://`).

## Verdict engine and trust boundary

`verifier.compute_verdict(cycle, tampered)` loads `chain-head-<cycle>.json` (off-host anchor, untouched) and `merkle-v2-leaves-<cycle>.json` (local leaf set), derives the prior head hash by walking `cyc-001 -> cyc-002 -> cyc-003`, and calls `core.verify(anchor, leaves, prior_head_hash=...)`.

Clean `cyc-003`: **100 / PASS**. Tamper mode applies `tamper_single_leaf()` (flip the first hex character of leaf index 4 in the local leaf dict only) — identical to AttestKit's `demo/demo_tamper.py` — yielding **58 / FAIL** with `merkle-root` and `head-hash-chain` both FAIL, while `host_console_view()` still reports `status=OK (clean)`. `narrate_verdict()` and `explain_failed_checks()` translate each failed check into plain English via the `PLAIN_ENGLISH` dictionary and always state the honest trust boundary.

Scores follow AttestKit's check-weight normalization: PASS >= 85, WARN for partial/skipped checks, FAIL if any check fails. No signature claims are made without key material (`dual-signature` is honestly modeled as WARN when signature keys are absent).

## Security model: irreversible-action consent gate

- `intents.classify_intent()` and `is_explicit_confirmation()` are pure, deterministic, and **never call an LLM** — model output cannot bypass the gate.
- `HotlineSession.handle("kill switch")` sets `pending_action = "kill_switch"` and returns a confirmation prompt. **No escalator is called.**
- Confirmation requires an affirmative token **and** an explicit `confirm` or `kill switch` phrase (e.g. "yes, I confirm the kill switch", "confirm kill switch"). A bare "yes" is rejected.
- Refusals (`no`, `cancel`, `abort`, `do not`, `never mind`, ...) clear the pending action, increment `refusal_count`, return `action="kill_switch_refused"`, and invoke no escalator.
- Any unrelated utterance while confirmation is pending **clears** the pending action (fail-closed), preventing stale confirmation across topics.
- In `sim` mode `SimulationEscalator` only records the event (`delivered=False`, `mode="sim"`). In `live` mode `WebhookEscalator` is used **only** when `HOTLINE_ESCALATION_WEBHOOK_URL` is explicitly configured.
- Webhook authenticity: in `live` mode `validate_twilio_signature()` checks `X-Twilio-Signature` (HMAC-SHA1 over URL + sorted POST parameters, constant-time compare) on `/twiml` and on WebSocket handshakes that include the header.
- Secrets exist only in environment variables / platform secret stores; no `.env`, key file, or credential is committed.

## Deployment & observability

Single stateless container (`Dockerfile`, Python 3.12-slim, port 8000, `/health` healthcheck). Call sessions live in process memory with an LRU-style cap (`MAX_SESSIONS = 1000`), which is appropriate for a hackathon demo/judge calls; multi-instance scaling would add a shared session store keyed by `callSid`. Structured INFO logs record `callSid`, `intent`, `action`, and `pending_confirmation` without logging secrets or caller PII.
