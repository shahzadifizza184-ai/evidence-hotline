"""Local, read-only verdict endpoint over sanitized AttestKit fixtures.

The Merkle/chain engine is a verbatim MIT copy of ``attestkit.src.attestkit.core``
(vendored as ``attestkit_core.py``). All fixtures are synthetic; nothing here
reads live AWS state, requires boto3, or touches production systems.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, Mapping

from . import attestkit_core as core

FIXTURES_DIR = Path(__file__).resolve().parents[2] / "fixtures"
SLUGS: tuple[str, ...] = ("cyc-001", "cyc-002", "cyc-003")
DEFAULT_CYCLE = "cyc-003"
TAMPER_LEAF_INDEX = 4

PLAIN_ENGLISH: dict[str, str] = {
    "merkle-root": (
        "the Merkle root check (merkle-root) failed. Every evidence leaf is rolled up into one "
        "fingerprint called a Merkle root, which is stored on the off-host anchor. "
        "One leaf in the local record was altered, so recomputing the fingerprint "
        "produces a different root than the anchored one. In plain English: a "
        "single line of evidence was edited after it was anchored."
    ),
    "head-hash-chain": (
        "the head-hash-chain check (head-hash-chain) failed. Each cycle's head hash is derived from "
        "the previous cycle's head hash plus this cycle's Merkle root, forming a "
        "chain. Because the Merkle root changed, this cycle no longer links to the "
        "prior cycle's head hash. In plain English: the edited cycle breaks the "
        "seal that ties it to the cycles before it."
    ),
    "cycle-pairing": (
        "The cycle-pairing check failed. The anchor and leaf set must be matched "
        "by exact cycle slug, never by newest timestamp."
    ),
    "leaf-set-integrity": (
        "The leaf-set-integrity check failed. The leaf count or the anchor digest "
        "does not match the published anchor."
    ),
    "telemetry-chain": (
        "The telemetry-chain check failed. Rehashing the rows in order does not "
        "reproduce the recorded chain hashes."
    ),
    "per-table-merkle-roots": (
        "The per-table Merkle roots check failed. At least one table's leaves no "
        "longer reproduce the root committed in the anchor."
    ),
    "leaf-set-fingerprints": (
        "The leaf-set fingerprints check failed. A table's ordered leaf hashes "
        "differ from the fingerprint in the anchor."
    ),
    "aggregate-merkle-root": (
        "The aggregate Merkle root check failed. The root over all table roots "
        "does not match the anchor's aggregate root."
    ),
    "dual-signature": (
        "The dual-signature check is a warning, not a pass. Without RSA and "
        "ML-DSA-65 public key material, integrity is verified from the S3 anchor "
        "only, and no signature claim is made."
    ),
    "freshness": "The freshness check failed. The anchor timestamp is invalid or stale.",
}

CLEAN_SPOKEN = (
    "Cycle {cycle} verified. Integrity score {score}, verdict {verdict}. "
    "The recomputed Merkle root matches the off-host anchor, and the head-hash "
    "chain links cleanly to the prior cycle. All anchored checks passed. "
    "Trust boundary: this proves integrity after anchoring, not that the host "
    "was clean before writing, and not that a canary fired."
)

TAMPER_SPOKEN = (
    "Verification of cycle {cycle} failed. Integrity score {score}, verdict {verdict}. "
    "The host console still reports clean, but the untouched off-host anchor caught "
    "the edit. {explanations} "
    "The score dropped from 100 to {score}, so this is a fail, not a partial pass. "
    "Trust boundary: this proves integrity after anchoring, not that the host was "
    "clean before writing, and not that a canary fired."
)


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def load_cycle(
    cycle: str = DEFAULT_CYCLE, fixtures_dir: Path | str = FIXTURES_DIR
) -> tuple[core.Anchor, core.LeafSet]:
    """Load an anchor and its exact cycle-matched leaf set from local fixtures."""
    base = Path(fixtures_dir)
    anchor = core.Anchor.from_dict(_load_json(base / f"chain-head-{cycle}.json"))
    leaves = core.LeafSet.from_dict(_load_json(base / f"merkle-v2-leaves-{cycle}.json"))
    return anchor, leaves


def tamper_single_leaf(leaf_dict: Mapping[str, Any]) -> dict[str, Any]:
    """Simulate the AttestKit host-root tamper: flip the first hex char of leaf 4."""
    edited = copy.deepcopy(dict(leaf_dict))
    leaves = list(edited["leaves"])
    index = TAMPER_LEAF_INDEX
    first = leaves[index][0]
    leaves[index] = ("e" if first != "e" else "f") + leaves[index][1:]
    edited["leaves"] = leaves
    return edited


def host_console_view(leaf_dict: Mapping[str, Any]) -> str:
    """Host-local shape check only — deliberately blind to the off-host anchor."""
    leaves = leaf_dict.get("leaves", [])
    slug = leaf_dict.get("cycle_slug", "?")
    ok = len(leaves) == leaf_dict.get("leaf_count") and all(
        isinstance(h, str) and len(h) == 64 for h in leaves
    )
    return (
        f"host console | cycle={slug} | leaves={len(leaves)} | "
        + ("status=OK (clean)" if ok else "status=ERROR")
    )


def _prior_head_hash(cycle: str, fixtures_dir: Path) -> str:
    """Walk the fixture chain up to ``cycle`` to obtain the preceding head hash."""
    if cycle not in SLUGS:
        raise ValueError(f"Unknown synthetic cycle {cycle!r}; expected one of {SLUGS}")
    prior = core.GENESIS_PREV_HASH
    for slug in SLUGS[: SLUGS.index(cycle)]:
        anchor, _ = load_cycle(slug, fixtures_dir)
        prior = anchor.head_hash
    return prior


def compute_verdict(
    cycle: str = DEFAULT_CYCLE,
    *,
    tampered: bool = False,
    fixtures_dir: Path | str = FIXTURES_DIR,
) -> dict[str, Any]:
    """Run the offline AttestKit verifier and return a structured verdict payload."""
    if cycle not in SLUGS:
        raise ValueError(f"Unknown synthetic cycle {cycle!r}; expected one of {SLUGS}")
    base = Path(fixtures_dir)
    anchor, clean_leaves = load_cycle(cycle, base)
    prior_hash = _prior_head_hash(cycle, base)

    if tampered:
        raw_leaves = _load_json(base / f"merkle-v2-leaves-{cycle}.json")
        edited_raw = tamper_single_leaf(raw_leaves)
        leaves = core.LeafSet.from_dict(edited_raw, source_key=clean_leaves.source_key)
        host_view = host_console_view(edited_raw)
    else:
        leaves = clean_leaves
        host_view = host_console_view(_load_json(base / f"merkle-v2-leaves-{cycle}.json"))

    result = core.verify(anchor, leaves, prior_head_hash=prior_hash)
    checks = [
        {
            "name": c.name,
            "status": c.status,
            "passed": c.passed,
            "partial": c.partial,
            "skip": c.skip,
            "detail": c.detail,
            "plain_english": PLAIN_ENGLISH.get(c.name, c.detail),
        }
        for c in result.checks
    ]
    failed = [c["name"] for c in checks if c["status"] == "FAIL"]
    warned = [c["name"] for c in checks if c["status"] == "WARN"]
    return {
        "cycle": cycle,
        "tampered": tampered,
        "score": result.score,
        "verdict": result.verdict,
        "checks": checks,
        "failed_checks": failed,
        "warn_checks": warned,
        "reason_codes": list(result.reason_codes),
        "cursor_state": result.cursor_state,
        "merkle_root": anchor.merkle_root,
        "recomputed_merkle_root": core.merkle_root(list(leaves.leaves)),
        "anchor_head_hash": anchor.head_hash,
        "leaf_count": len(leaves.leaves),
        "host_console": host_view,
        "trust_boundary": result.trust_boundary,
        "fixtures": "synthetic",
    }


def explain_failed_checks(verdict: Mapping[str, Any]) -> str:
    """Plain-English narration for each non-passing check, in check order."""
    non_pass = [c for c in verdict["checks"] if c["status"] in {"FAIL", "WARN"}]
    if not non_pass:
        return "No failed or warning checks; every executed check passed."
    parts = []
    for idx, check in enumerate(non_pass, start=1):
        prefix = "First, " if idx == 1 and len(non_pass) > 1 else (
            "Second, " if idx == 2 and len(non_pass) > 1 else ""
        )
        parts.append(f"{prefix}{check['plain_english']}")
    return " ".join(parts)


def narrate_verdict(verdict: Mapping[str, Any]) -> str:
    """Turn a structured verdict into natural, speakable operator prose."""
    if verdict["verdict"] == "PASS":
        return CLEAN_SPOKEN.format(
            cycle=verdict["cycle"],
            score=verdict["score"],
            verdict=verdict["verdict"],
        )
    return TAMPER_SPOKEN.format(
        cycle=verdict["cycle"],
        score=verdict["score"],
        verdict=verdict["verdict"],
        explanations=explain_failed_checks(verdict),
    )
