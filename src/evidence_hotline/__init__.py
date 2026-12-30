"""Evidence Hotline — judge-dialable voice narration of AttestKit verdicts."""

from .config import Settings
from .dialogue import HotlineSession, Turn
from .verifier import DEFAULT_CYCLE, SLUGS, compute_verdict, narrate_verdict

__all__ = [
    "DEFAULT_CYCLE",
    "SLUGS",
    "HotlineSession",
    "Settings",
    "Turn",
    "compute_verdict",
    "narrate_verdict",
]
