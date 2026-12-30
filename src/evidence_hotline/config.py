"""Environment-only configuration. No secrets are ever stored in source or fixtures."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_WELCOME = (
    "Welcome to Evidence Hotline. I read tamper-evident verdicts from signed "
    "off-host anchors. Say verify cycle for a score, trigger test alarm to see "
    "a tamper, explain verdict for plain English, or kill switch to escalate an "
    "incident with your spoken confirmation."
)


@dataclass(frozen=True)
class Settings:
    """Runtime settings resolved strictly from environment variables."""

    mode: str = "sim"
    fixtures_dir: Path = Path(__file__).resolve().parents[2] / "fixtures"
    public_base_url: str = ""
    twilio_account_sid: str = ""
    twilio_auth_token: str = ""
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"
    bedrock_region: str = ""
    bedrock_model_id: str = ""
    bedrock_profile: str = ""
    llm_polish: bool = False
    welcome_greeting: str = DEFAULT_WELCOME
    voice: str = "Polly.Amazon"
    stt_webhook_url: str = ""
    tts_webhook_url: str = ""
    escalation_webhook_url: str = ""

    @classmethod
    def from_env(cls) -> "Settings":
        raw_mode = os.getenv("HOTLINE_MODE", "sim").strip().lower()
        if raw_mode not in {"sim", "live"}:
            raw_mode = "sim"
        return cls(
            mode=raw_mode,
            fixtures_dir=Path(
                os.getenv("HOTLINE_FIXTURES_DIR")
                or str(Path(__file__).resolve().parents[2] / "fixtures")
            ),
            public_base_url=os.getenv("HOTLINE_PUBLIC_BASE_URL", "").strip(),
            twilio_account_sid=os.getenv("TWILIO_ACCOUNT_SID", "").strip(),
            twilio_auth_token=os.getenv("TWILIO_AUTH_TOKEN", "").strip(),
            openai_api_key=os.getenv("OPENAI_API_KEY", "").strip(),
            openai_model=os.getenv("OPENAI_MODEL", "gpt-4o-mini").strip(),
            bedrock_region=os.getenv("BEDROCK_REGION", "").strip(),
            bedrock_model_id=os.getenv("BEDROCK_MODEL_ID", "").strip(),
            bedrock_profile=os.getenv("BEDROCK_PROFILE", "").strip(),
            llm_polish=os.getenv("HOTLINE_LLM_POLISH", "0").strip().lower()
            in {"1", "true", "yes", "on"},
            welcome_greeting=os.getenv("HOTLINE_WELCOME_GREETING") or DEFAULT_WELCOME,
            voice=os.getenv("HOTLINE_TWILIO_VOICE", "Polly.Amazon").strip(),
            stt_webhook_url=os.getenv("HOTLINE_STT_WEBHOOK_URL", "").strip(),
            tts_webhook_url=os.getenv("HOTLINE_TTS_WEBHOOK_URL", "").strip(),
            escalation_webhook_url=os.getenv("HOTLINE_ESCALATION_WEBHOOK_URL", "").strip(),
        )

    def llm_provider(self) -> str | None:
        if self.openai_api_key:
            return "openai"
        if self.bedrock_region and self.bedrock_model_id:
            return "bedrock"
        return None

    def require_live_credentials(self) -> None:
        """Fail loudly when switching to live Twilio mode without credentials."""
        missing = [
            name
            for name, value in (
                ("TWILIO_ACCOUNT_SID", self.twilio_account_sid),
                ("TWILIO_AUTH_TOKEN", self.twilio_auth_token),
            )
            if not value
        ]
        if missing:
            raise RuntimeError(
                "Live Twilio mode requires environment variables: " + ", ".join(missing)
            )
