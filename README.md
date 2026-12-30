# Evidence Hotline

**Judge-dialable voice agent that narrates tamper-evident AttestKit verdicts, explains failed Merkle checks in plain English, and escalates a kill-switch incident only after explicit spoken confirmation.**

Twilio Voice AI Hackathon submission ($30,000; deadline **Jan 25 2027 17:00 PT**).
MIT licensed. Offline-first: the entire demo runs with **zero credentials**.

## The 60-second story

A host console says `status=OK (clean)` after a single leaf hash is edited. The judge calls Evidence Hotline and hears the independent off-host verdict: **score 100 / PASS -> score 58 / FAIL**, with plain-English explanations of why `merkle-root` and `head-hash-chain` failed. Asking for the kill switch **never** executes immediately — the caller must say an explicit confirmation phrase; refusing or saying only "yes" takes no action.

> **Honest trust boundary:** AttestKit proves the integrity of telemetry *once written to an off-host S3 anchor* and that leaves match the Merkle root / head-hash chain. It does **not** prove the host was uncompromised before writing, nor that a canary fired if no telemetry was generated. All shipped fixtures are synthetic; no live AWS or production kill switch is touched.

## Quickstart — offline simulation (no credentials)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

# Deterministic scripted judge call (verify -> tamper -> explain -> refuse -> confirm)
python3 simulate.py
python3 simulate.py --script refusal
python3 simulate.py --transcript captions.txt
python3 simulate.py --script interactive

# Run the HTTP + WebSocket bridge locally in sim mode
uvicorn app:app --host 0.0.0.0 --port 8000
curl -s "http://localhost:8000/api/verdict?cycle=cyc-003&tampered=false" | python3 -m json.tool
curl -s -X POST http://localhost:8000/api/turn \
  -H 'Content-Type: application/json' \
  -d '{"utterance":"trigger test alarm","session_id":"judge"}'
```

`?mode=sim` on `/twiml`, `/ws/conversation-relay`, and `/ws/media-streams` forces deterministic offline mode even if `HOTLINE_MODE=live`. `python3 simulate.py --ws "ws://127.0.0.1:8000/ws/conversation-relay?mode=sim"` drives the real WebSocket bridge with scripted transcripts.

### Judge phrases (or DTMF 1-4)

| Spoken phrase | DTMF | Behavior |
|---|---|---|
| "verify cycle" | 1 | Reads `cyc-003` anchor verdict: **100 / PASS** |
| "trigger test alarm" | 2 | Tampers one synthetic leaf locally; reads **58 / FAIL** while host console stays clean |
| "explain verdict" | 3 | Plain-English `merkle-root` and `head-hash-chain` explanation + trust boundary |
| "kill switch" | 4 | Requests explicit spoken confirmation; **no action yet** |
| "no, cancel" | - | Refusal: clears confirmation, **no action taken** |
| "yes, I confirm the kill switch" | - | Escalates synthetic incident `ESH-...` (simulation only unless a live webhook is configured) |

Any unrelated utterance while a confirmation is pending **clears** the pending action (fail-closed). A bare "yes" is never sufficient.

## Environment variables (secrets from environment only)

No credentials are committed or baked into the container image.

| Variable | Purpose |
|---|---|
| `HOTLINE_MODE` | `sim` (default) or `live` |
| `HOTLINE_PUBLIC_BASE_URL` | Public HTTPS origin used to build `wss://` relay URL in TwiML |
| `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN` | Required in `live` mode; token validates `X-Twilio-Signature` |
| `OPENAI_API_KEY` / `OPENAI_MODEL` | Optional speech polish (`HOTLINE_LLM_POLISH=1`) |
| `BEDROCK_REGION`, `BEDROCK_MODEL_ID`, `BEDROCK_PROFILE` | Alternative Bedrock speech polish (`boto3` optional) |
| `HOTLINE_ESCALATION_WEBHOOK_URL` | Optional live kill-switch escalation endpoint |
| `HOTLINE_STT_WEBHOOK_URL`, `HOTLINE_TTS_WEBHOOK_URL` | Optional Media Streams STT/TTS adapters |

## Twilio setup and judge-dialable number

1. **Conversation Relay trial limitation (critical):** Twilio Conversation Relay / Agent Connect is **not available on Trial accounts**. By **Jan 22 2027 12:00 PM PT**, request the one-time **$25 promotional credit** in the Twilio Console (allow ~3 business days; the credit expires **Jan 25 2027 17:00 PT**). Upgrade and enable Conversation Relay before the deadline.
2. **Trial fallback:** If the promo is unavailable, use the Media Streams path (`/twiml/media-streams` + `/ws/media-streams`, which works on trial with 75 free voice minutes). Wire `HOTLINE_STT_WEBHOOK_URL` and `HOTLINE_TTS_WEBHOOK_URL` to your STT/TTS service; Conversation Relay handles STT/TTS natively with no extra keys.
3. Buy a Twilio phone number with **Voice** enabled and point its **A call comes in** webhook to `https://<YOUR_HOST>/twiml` (HTTP POST). In `live` mode the app verifies `X-Twilio-Signature` using `TWILIO_AUTH_TOKEN`.
4. Free judge access: keep the number, HTTPS host, and public repo live until judging ends. Set `HOTLINE_WELCOME_GREETING` to introduce the four commands in the first 10 seconds of the call.
5. Banned jurisdictions apply to the contest (including Brazil, Quebec, Russia, Crimea, Cuba, Iran, DPRK, and OFAC-sanctioned regions) — verify entrant eligibility before submitting.

## Deploy to AWS App Runner (or ECS)

```bash
# Build/push image to ECR (AWS CLI, on your own machine — no credentials in this repo)
aws ecr create-repository --repository-name evidence-hotline
docker build -t evidence-hotline .
docker tag evidence-hotline:latest <ACCOUNT>.dkr.ecr.<REGION>.amazonaws.com/evidence-hotline:latest
docker push <ACCOUNT>.dkr.ecr.<REGION>.amazonaws.com/evidence-hotline:latest

aws apprunner create-service --service-name evidence-hotline \
  --source-configuration '{
    "ImageRepository": {
      "ImageIdentifier": "<ACCOUNT>.dkr.ecr.<REGION>.amazonaws.com/evidence-hotline:latest",
      "ImageRepositoryType": "ECR",
      "ImageConfiguration": {
        "Port": "8000",
        "RuntimeEnvironmentVariables": {
          "HOTLINE_MODE": "live",
          "HOTLINE_PUBLIC_BASE_URL": "https://<APPRUNNER-URL>"
        }
      }
    },
    "AutoDeploymentsEnabled": false
  }'
```

Then set `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, and optional LLM keys as **App Runner secrets** (never in source or ECR layers), point the Twilio number's voice webhook at `https://<APPRUNNER-URL>/twiml`, and confirm `/health` returns 200 and a test call reaches the welcome greeting. For ECS Fargate, use the same image and port 8000 with an HTTPS load balancer (required for `wss://` Conversation Relay).

Local Docker: `docker compose up --build` then open `http://localhost:8000/health`.

## Contest deliverables

- `ARCHITECTURE.md` — component topology, protocol messages, security model
- `DEMO-SCRIPT.md` — <3-minute public YouTube video script (live call in first 10-15 seconds)
- `DESCRIPTION.md` — Devpost text description, audience, and Twilio use
- `LICENSE` — MIT, detectable in repository About
- `tests/` — 37 pytest tests covering intent routing, verdict narration, and the confirmation gate

## Honest gaps before submission

Requires your own accounts/assets: a Twilio account + $25 promo/upgrade + judge-dialable number, a public HTTPS deployment, a public GitHub repo with MIT in About, and a recorded <3-minute public YouTube demo opening with a live call. Live AWS/kill-switch integrations are intentionally stubbed to env-configured adapters; no production credentials are present here.
