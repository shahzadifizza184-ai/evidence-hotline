"""Twilio Conversation Relay + Media Streams WebSocket bridge.

Credentials and endpoints are read from environment variables only (see config.py).
The Twilio signature validator uses only the Python standard library, so no
Twilio SDK or secrets are baked into the image.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
from typing import Any, Mapping
from urllib.parse import urlencode, urlparse, urlunparse
from xml.sax.saxutils import escape

from .config import Settings
from .dialogue import HotlineSession, Turn

logger = logging.getLogger("evidence_hotline.twilio")

DTMF_COMMANDS = {
    "1": "verify cycle",
    "2": "trigger test alarm",
    "3": "explain verdict",
    "4": "kill switch",
}


def to_websocket_url(base_url: str, path: str, query: Mapping[str, str] | None = None) -> str:
    """Convert an https:// public base URL into a wss:// WebSocket URL."""
    parsed = urlparse(base_url or "")
    scheme = "wss" if parsed.scheme in {"https", "wss"} else "ws"
    netloc = parsed.netloc or "localhost:8000"
    merged = dict(query or {})
    q = urlencode(merged)
    return urlunparse((scheme, netloc, path, "", q, ""))


def build_twiml(
    base_url: str,
    *,
    mode: str = "live",
    welcome_greeting: str,
    voice: str = "Polly.Amazon",
) -> str:
    """Return TwiML that connects an inbound call to Conversation Relay."""
    ws_url = to_websocket_url(base_url, "/ws/conversation-relay", {"mode": mode})
    greeting = (
        welcome_greeting
        if mode == "live"
        else "Welcome to Evidence Hotline offline simulation. " + welcome_greeting
    )
    attrs = (
        f'url="{escape(ws_url, {chr(34): "&quot;"})}" '
        f'welcomeGreeting="{escape(greeting, {chr(34): "&quot;"})}" '
        'welcomeGreetingInterruptible="true" '
        f'voice="{escape(voice, {chr(34): "&quot;"})}" '
        'dtmfDetection="true" '
        'transcribeSpeech="true"'
    )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<Response>\n"
        f"  <Connect>\n    <ConversationRelay {attrs} />\n  </Connect>\n"
        "</Response>\n"
    )


def build_media_streams_twiml(
    base_url: str, *, mode: str = "live", welcome_greeting: str
) -> str:
    """Return TwiML for the Media Streams fallback (works on Twilio trial accounts)."""
    ws_url = to_websocket_url(base_url, "/ws/media-streams", {"mode": mode})
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<Response>\n"
        f'  <Say voice="Polly.Amazon">{escape(welcome_greeting)}</Say>\n'
        "  <Connect>\n"
        f'    <Stream url="{escape(ws_url, {chr(34): "&quot;"})}">\n'
        f'      <Parameter name="mode" value="{escape(mode)}" />\n'
        "    </Stream>\n"
        "  </Connect>\n"
        "</Response>\n"
    )


def validate_twilio_signature(
    url: str, params: Mapping[str, Any], signature: str, auth_token: str
) -> bool:
    """Validate the X-Twilio-Signature HMAC-SHA1 over the request URL and POST params."""
    if not auth_token or not signature:
        return False
    sorted_pairs = sorted((str(k), str(v)) for k, v in params.items())
    message = url + "".join(k + v for k, v in sorted_pairs)
    expected = base64.b64encode(
        hmac.new(auth_token.encode("utf-8"), message.encode("utf-8"), hashlib.sha1).digest()
    ).decode("ascii")
    return hmac.compare_digest(expected, signature)


def _extract_transcript(data: Mapping[str, Any]) -> str:
    for key in ("voicePrompt", "speech", "transcript", "utterance", "text"):
        value = data.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _is_interim(data: Mapping[str, Any]) -> bool:
    if data.get("last") is False:
        return True
    if data.get("isFinal") is False:
        return True
    return bool(data.get("interim"))


POLISH_SYSTEM = (
    "You polish an Evidence Hotline operator script for natural spoken delivery. "
    "Keep EVERY exact number, score, verdict word (PASS/WARN/FAIL), check name "
    "(merkle-root, head-hash-chain), trust-boundary statement, and confirmation "
    "phrase verbatim. Never add claims or remove the confirmation requirement. "
    "Reply with at most 100 words and no preamble."
)


def polish_speech(text: str, settings: Settings) -> str:
    """Optional env-configured LLM polish; deterministic text is the safe fallback."""
    if not settings.llm_polish:
        return text
    provider = settings.llm_provider()
    if provider == "openai":
        return _polish_openai(text, settings)
    if provider == "bedrock":
        return _polish_bedrock(text, settings)
    return text


def _polish_openai(text: str, settings: Settings) -> str:
    import urllib.error
    import urllib.request

    payload = {
        "model": settings.openai_model,
        "temperature": 0,
        "max_tokens": 220,
        "messages": [
            {"role": "system", "content": POLISH_SYSTEM},
            {"role": "user", "content": text},
        ],
    }
    req = urllib.request.Request(
        "https://api.openai.com/v1/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + settings.openai_api_key,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        polished = body["choices"][0]["message"]["content"].strip()
        return polished or text
    except (urllib.error.URLError, KeyError, IndexError, ValueError, OSError) as exc:
        logger.warning("OpenAI polish unavailable, using deterministic speech: %s", exc)
        return text


def _polish_bedrock(text: str, settings: Settings) -> str:
    try:
        import boto3
    except ImportError:
        logger.warning("boto3 not installed; using deterministic speech")
        return text
    try:
        kwargs: dict[str, Any] = {"region_name": settings.bedrock_region}
        if settings.bedrock_profile:
            kwargs["profile_name"] = settings.bedrock_profile
        client = boto3.client("bedrock-runtime", **kwargs)
        response = client.converse(
            modelId=settings.bedrock_model_id,
            system=[{"text": POLISH_SYSTEM}],
            messages=[{"role": "user", "content": [{"text": text}]}],
            inferenceConfig={"temperature": 0, "maxTokens": 220},
        )
        polished = response["output"]["message"]["content"][0]["text"].strip()
        return polished or text
    except Exception as exc:  # noqa: BLE001 - degrade gracefully to deterministic TTS
        logger.warning("Bedrock polish unavailable, using deterministic speech: %s", exc)
        return text


class ConversationRelayBridge:
    """Maps Conversation Relay JSON messages to HotlineSession turns."""

    def __init__(self, session: HotlineSession, settings: Settings) -> None:
        self.session = session
        self.settings = settings
        self.closed = False
        self.call_sid = ""

    def handle_message(self, data: Mapping[str, Any]) -> list[dict[str, Any]]:
        msg_type = str(data.get("type", "")).lower()
        if msg_type == "setup":
            self.call_sid = str(data.get("callSid", ""))
            logger.info("Conversation Relay setup callSid=%s", self.call_sid)
            return []
        if msg_type == "hangup":
            self.closed = True
            return []
        if msg_type == "dtmf":
            digit = str(data.get("dtmfTone") or data.get("digit") or "").strip()
            utterance = DTMF_COMMANDS.get(digit)
            if utterance:
                return self._speak(utterance)
            return self._speak("help")
        if msg_type in {"prompt", "speech", "transcript", "utterance"}:
            if _is_interim(data):
                return []
            transcript = _extract_transcript(data)
            if transcript:
                return self._speak(transcript)
            return []
        if msg_type == "setupupdate":
            return []
        logger.debug("Ignoring Conversation Relay message type=%s", msg_type)
        return []

    def _speak(self, utterance: str) -> list[dict[str, Any]]:
        turn: Turn = self.session.handle(utterance)
        logger.info(
            "turn intent=%s action=%s pending=%s",
            turn.intent,
            turn.action,
            turn.pending_confirmation,
        )
        return [
            {
                "type": "text",
                "text": polish_speech(turn.speech, self.settings),
                "last": True,
                "voice": self.settings.voice,
                "preemptible": True,
            }
        ]


class MediaStreamsBridge:
    """Media Streams transport with optional env-configured STT/TTS webhooks.

    Conversation Relay is the primary path (Twilio handles STT/TTS). This bridge
    keeps trial accounts and custom STT/TTS pipelines supported with the same
    deterministic HotlineSession state machine.
    """

    MULAW_SILENCE = base64.b64encode(b"\xff" * 160).decode("ascii")

    def __init__(self, session: HotlineSession, settings: Settings) -> None:
        self.session = session
        self.settings = settings
        self.stream_sid = ""
        self.call_sid = ""
        self.closed = False

    def handle_message(self, data: Mapping[str, Any]) -> list[dict[str, Any]]:
        event = str(data.get("event", "")).lower()
        if event == "connected":
            return []
        if event == "start":
            start = data.get("start") or {}
            self.stream_sid = str(start.get("streamSid", ""))
            self.call_sid = str(start.get("callSid", ""))
            logger.info("Media Streams start callSid=%s", self.call_sid)
            return []
        if event in {"stop", "closed"}:
            self.closed = True
            return []
        if event != "media":
            return []
        media = data.get("media") or {}
        payload = str(media.get("payload", ""))
        if not payload:
            return []
        transcript = self._transcribe(payload)
        if not transcript:
            return []
        turn = self.session.handle(transcript)
        speech = polish_speech(turn.speech, self.settings)
        audio = self._synthesize(speech)
        return [
            {
                "event": "media",
                "streamSid": self.stream_sid,
                "media": {"payload": audio},
            }
        ]

    def _transcribe(self, payload: str) -> str:
        url = self.settings.stt_webhook_url
        if not url:
            return ""
        try:
            import urllib.request

            req = urllib.request.Request(
                url,
                data=json.dumps(
                    {
                        "payload": payload,
                        "encoding": "audio/x-mulaw",
                        "sampleRate": 8000,
                        "callSid": self.call_sid,
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            return str(body.get("transcript", "")).strip()
        except Exception as exc:  # noqa: BLE001 - keep the call alive
            logger.warning("STT webhook unavailable: %s", exc)
            return ""

    def _synthesize(self, speech: str) -> str:
        url = self.settings.tts_webhook_url
        if not url:
            return self.MULAW_SILENCE
        try:
            import urllib.request

            req = urllib.request.Request(
                url,
                data=json.dumps({"text": speech, "encoding": "audio/x-mulaw"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            return str(body.get("payload") or self.MULAW_SILENCE)
        except Exception as exc:  # noqa: BLE001 - keep the call alive
            logger.warning("TTS webhook unavailable: %s", exc)
            return self.MULAW_SILENCE
