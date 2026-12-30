"""Evidence Hotline — FastAPI + Twilio Conversation Relay / Media Streams bridge.

Offline by default (mode=sim): zero credentials, deterministic AttestKit verdicts.
Live Twilio mode reads TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN and optional
OPENAI_API_KEY / BEDROCK_* strictly from environment variables.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import Response
from pydantic import BaseModel, Field

from evidence_hotline.config import Settings
from evidence_hotline.dialogue import (
    HotlineSession,
    SimulationEscalator,
    WebhookEscalator,
)
from evidence_hotline.twilio_bridge import (
    ConversationRelayBridge,
    MediaStreamsBridge,
    build_media_streams_twiml,
    build_twiml,
    validate_twilio_signature,
)
from evidence_hotline.verifier import (
    DEFAULT_CYCLE,
    SLUGS,
    compute_verdict,
    narrate_verdict,
)

app = FastAPI(
    title="Evidence Hotline",
    version="1.0.0",
    description="Judge-dialable voice narration of AttestKit tamper-evident verdicts.",
)

MAX_SESSIONS = 1000
_sessions: dict[str, HotlineSession] = {}


def current_settings() -> Settings:
    return Settings.from_env()


def _resolve_mode(requested: str | None, settings: Settings) -> str:
    mode = (requested or settings.mode or "sim").strip().lower()
    if mode not in {"sim", "live"}:
        raise HTTPException(status_code=400, detail="mode must be 'sim' or 'live'")
    return mode


def get_session(session_id: str, settings: Settings) -> HotlineSession:
    if session_id not in _sessions:
        if len(_sessions) >= MAX_SESSIONS:
            del _sessions[next(iter(_sessions))]
        escalator = (
            WebhookEscalator(settings.escalation_webhook_url, settings.mode)
            if settings.mode == "live" and settings.escalation_webhook_url
            else SimulationEscalator(settings.mode)
        )
        _sessions[session_id] = HotlineSession(escalator=escalator)
    return _sessions[session_id]


class VerdictRequest(BaseModel):
    cycle: str = DEFAULT_CYCLE
    tampered: bool = False


class TurnRequest(BaseModel):
    utterance: str
    session_id: str = "judge"
    mode: str | None = None
    cycle: str = DEFAULT_CYCLE


@app.get("/")
def root() -> dict[str, Any]:
    settings = current_settings()
    return {
        "service": "Evidence Hotline",
        "mode": settings.mode,
        "credentials_in_files": False,
        "fixtures": "synthetic",
        "endpoints": [
            "/health",
            "/api/verdict",
            "/api/turn",
            "/twiml",
            "/twiml/media-streams",
            "/ws/conversation-relay",
            "/ws/media-streams",
        ],
    }


@app.get("/health")
def health() -> dict[str, Any]:
    settings = current_settings()
    return {
        "status": "ok",
        "mode": settings.mode,
        "fixtures": "synthetic",
        "fixtures_dir": str(settings.fixtures_dir),
        "cycles": list(SLUGS),
    }


def _verdict_payload(cycle: str, tampered: bool, settings: Settings) -> dict[str, Any]:
    if cycle not in SLUGS:
        raise HTTPException(
            status_code=400, detail=f"Unknown synthetic cycle {cycle!r}; choose from {SLUGS}"
        )
    verdict = compute_verdict(cycle, tampered=tampered, fixtures_dir=settings.fixtures_dir)
    return {**verdict, "speech": narrate_verdict(verdict)}


@app.get("/api/verdict")
def get_verdict(
    cycle: str = Query(default=DEFAULT_CYCLE),
    tampered: bool = Query(default=False),
) -> dict[str, Any]:
    return _verdict_payload(cycle, tampered, current_settings())


@app.post("/api/verdict")
def post_verdict(body: VerdictRequest) -> dict[str, Any]:
    return _verdict_payload(body.cycle, body.tampered, current_settings())


@app.post("/api/turn")
def post_turn(body: TurnRequest) -> dict[str, Any]:
    settings = current_settings()
    _resolve_mode(body.mode, settings)
    session = get_session(body.session_id, settings)
    session.cycle = body.cycle
    if body.cycle not in SLUGS:
        raise HTTPException(
            status_code=400, detail=f"Unknown synthetic cycle {body.cycle!r}; choose from {SLUGS}"
        )
    turn = session.handle(body.utterance)
    return {
        "intent": turn.intent,
        "speech": turn.speech,
        "action": turn.action,
        "pending_confirmation": turn.pending_confirmation,
        "confirmation_cleared": turn.confirmation_cleared,
        "verdict": turn.verdict,
        "escalation": turn.escalation,
        "session": {
            "tampered": session.tampered,
            "escalations": len(session.escalation_events),
            "refusals": session.refusal_count,
            "pending_confirmation": session.pending_action,
        },
    }


def _verify_webhook_signature(request: Request, settings: Settings, params: dict[str, Any]) -> None:
    if settings.mode != "live" or not settings.twilio_auth_token:
        return
    signature = request.headers.get("x-twilio-signature", "")
    if not validate_twilio_signature(str(request.url), params, signature, settings.twilio_auth_token):
        raise HTTPException(status_code=403, detail="Invalid X-Twilio-Signature")


@app.get("/twiml", response_class=Response)
async def twiml_get(request: Request, mode: str | None = None) -> Response:
    settings = current_settings()
    effective_mode = _resolve_mode(mode, settings)
    _verify_webhook_signature(request, settings, dict(request.query_params))
    base_url = settings.public_base_url or str(request.base_url).rstrip("/")
    xml = build_twiml(
        base_url,
        mode=effective_mode,
        welcome_greeting=settings.welcome_greeting,
        voice=settings.voice,
    )
    return Response(content=xml, media_type="application/xml")


@app.post("/twiml", response_class=Response)
async def twiml_post(request: Request, mode: str | None = None) -> Response:
    settings = current_settings()
    effective_mode = _resolve_mode(mode, settings)
    form = dict(await request.form())
    _verify_webhook_signature(request, settings, form)
    base_url = settings.public_base_url or str(request.base_url).rstrip("/")
    xml = build_twiml(
        base_url,
        mode=effective_mode,
        welcome_greeting=settings.welcome_greeting,
        voice=settings.voice,
    )
    return Response(content=xml, media_type="application/xml")


@app.get("/twiml/media-streams", response_class=Response)
async def twiml_media_streams(request: Request, mode: str | None = None) -> Response:
    settings = current_settings()
    effective_mode = _resolve_mode(mode, settings)
    _verify_webhook_signature(request, settings, dict(request.query_params))
    base_url = settings.public_base_url or str(request.base_url).rstrip("/")
    xml = build_media_streams_twiml(
        base_url, mode=effective_mode, welcome_greeting=settings.welcome_greeting
    )
    return Response(content=xml, media_type="application/xml")


async def _websocket_session(
    websocket: WebSocket,
    *,
    transport: str,
    mode: str | None,
    session_id: str | None,
) -> None:
    settings = current_settings()
    effective_mode = _resolve_mode(mode, settings)
    if effective_mode == "live":
        settings.require_live_credentials()
        signature = websocket.headers.get("x-twilio-signature", "")
        if settings.twilio_auth_token and signature:
            query = dict(websocket.query_params)
            if not validate_twilio_signature(
                str(websocket.url), query, signature, settings.twilio_auth_token
            ):
                await websocket.close(code=1008, reason="Invalid Twilio signature")
                return

    sid = session_id or f"ws-{id(websocket)}"
    session = get_session(sid, settings)
    await websocket.accept()

    bridge = (
        ConversationRelayBridge(session, settings)
        if transport == "conversation-relay"
        else MediaStreamsBridge(session, settings)
    )
    try:
        while not bridge.closed:
            raw = await websocket.receive_text()
            try:
                data = json.loads(raw)
            except ValueError:
                await websocket.send_json(
                    {"type": "text", "text": "I could not parse that message.", "last": True}
                )
                continue
            if not isinstance(data, dict):
                continue
            for outbound in bridge.handle_message(data):
                await websocket.send_json(outbound)
    except WebSocketDisconnect:
        pass
    finally:
        _sessions.pop(sid, None)


@app.websocket("/ws/conversation-relay")
@app.websocket("/ws")
async def ws_conversation_relay(
    websocket: WebSocket,
    mode: str | None = None,
    session_id: str | None = None,
) -> None:
    await _websocket_session(
        websocket, transport="conversation-relay", mode=mode, session_id=session_id
    )


@app.websocket("/ws/media-streams")
async def ws_media_streams(
    websocket: WebSocket,
    mode: str | None = None,
    session_id: str | None = None,
) -> None:
    await _websocket_session(
        websocket, transport="media-streams", mode=mode, session_id=session_id
    )
