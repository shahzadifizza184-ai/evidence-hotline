"""Deterministic, offline attestation engine for anchored telemetry.

The verifier never talks to AWS: callers supply already-downloaded anchors and
leaf sets (from ``s3_store`` or local fixtures). Canonical hashing, the per-table
row chain, and the Merkle tree are pure Python so that an auditor can reproduce
every digest without boto3, credentials, or network access.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Mapping, Sequence

__all__ = [
    "TABLES",
    "EXCLUDE_COLUMNS",
    "GENESIS_PREV_HASH",
    "TRUST_BOUNDARY",
    "CHECK_WEIGHTS",
    "Anchor",
    "LeafSet",
    "Check",
    "VerificationResult",
    "canonical_json",
    "canonical_sha256",
    "canonical_row_hash",
    "merkle_root",
    "leaf_fingerprint",
    "aggregate_merkle_root",
    "compute_anchor_sha256",
    "derive_head_hash",
    "recompute_table_chain",
    "verify",
]

TABLES: tuple[str, ...] = (
    "events",
    "credentials",
    "tokens",
    "alerts",
    "dns_queries",
)

# Fields that enrich a row after publication are excluded from the row hash so
# that enrichment never invalidates the chain. ``chain_hash`` is always excluded
# because it is the output of this hash function.
EXCLUDE_COLUMNS: dict[str, frozenset[str]] = {
    "events": frozenset(
        {
            "chain_hash",
            "country",
            "city",
            "asn",
            "org",
            "is_scanner",
            "scanner_name",
            "enriched",
        }
    ),
    "credentials": frozenset({"chain_hash"}),
    "tokens": frozenset({"chain_hash", "triggered_count", "last_trigger", "last_trigger_src"}),
    "alerts": frozenset({"chain_hash", "notified"}),
    "dns_queries": frozenset({"chain_hash"}),
}

# Deliberately a non-hex sentinel: "0" * 64 would collide with the 12-digit
# sanitization rule used on public artifacts.
GENESIS_PREV_HASH = "GENESIS"

TRUST_BOUNDARY = (
    "AttestKit proves the integrity of telemetry once written to the off-host S3 anchor, "
    "that committed leaves match the Merkle root/head hash, and that the anchored chain is "
    "continuous. It does NOT prove the host was uncompromised before writing telemetry. "
    "It does NOT prove a canary fired if no telemetry was generated (absence of telemetry "
    "cannot be detected by hashing). It does NOT enforce immutability itself; S3 Object Lock "
    "in an independent account is assumed. It complements rather than replaces CloudTrail "
    "log validation, which authenticates AWS-delivered files only. It supports evidence for "
    "SOC 2 CC7.2, NIST SP 800-53 AU-9, and ISO/IEC 27001:2022 A.8.15; it does not grant "
    "certification or compliance guarantees."
)

# Relative weights per check; normalized to 100 over the checks actually run so
# that an optional check (e.g. freshness) never distorts the integrity score.
CHECK_WEIGHTS: dict[str, int] = {
    "anchors-present": 30,
    "v2-version": 10,
    "cycle-pairing": 20,
    "leaf-set-integrity": 16,
    "per-table-merkle-roots": 30,
    "leaf-set-fingerprints": 10,
    "aggregate-merkle-root": 20,
    "merkle-root": 26,
    "head-hash-chain": 16,
    "telemetry-chain": 22,
    "dual-signature": 20,
    "freshness": 10,
}

_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_PASS_THRESHOLD = 85


def canonical_json(obj: Any) -> str:
    """Return compact, key-sorted JSON so identical objects always hash alike."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_sha256(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def canonical_row_hash(
    prev_hash: str,
    row_dict: Mapping[str, Any],
    exclude_cols: frozenset[str] | set[str] | tuple[str, ...],
) -> str:
    """Hash one telemetry row in sequence, binding it to the preceding chain hash.

    ``None`` values serialize as empty strings and enrichment columns are dropped,
    keeping the digest stable across enrichment passes.
    """
    items = sorted(
        (k, "" if v is None else v)
        for k, v in row_dict.items()
        if k not in exclude_cols
    )
    canon = json.dumps(items, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256((str(prev_hash) + "|" + canon).encode("utf-8")).hexdigest()


def merkle_root(leaves: Sequence[str]) -> str:
    """SHA-256 Merkle root over leaf hash strings; duplicates an odd last leaf."""
    if not leaves:
        return hashlib.sha256(b"").hexdigest()
    level = [str(leaf).encode("utf-8") for leaf in leaves]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [
            hashlib.sha256(level[i] + level[i + 1]).digest()
            for i in range(0, len(level), 2)
        ]
    return level[0].hex()


def leaf_fingerprint(leaves: Sequence[str]) -> str:
    """Compact fingerprint of an ordered leaf-hash set."""
    return hashlib.sha256("|".join(str(leaf) for leaf in leaves).encode("utf-8")).hexdigest()


def aggregate_merkle_root(table_roots: Sequence[str]) -> str:
    """Merkle root over per-table roots, in the anchor's declared table order."""
    return merkle_root(table_roots)


def derive_head_hash(prior_head_hash: str | None, root: str) -> str:
    """Bind a cycle's Merkle root to the previous cycle's head hash."""
    prior = prior_head_hash or GENESIS_PREV_HASH
    return hashlib.sha256(f"attestkit:v2|{prior}|{root}".encode("utf-8")).hexdigest()


def recompute_table_chain(
    rows: Sequence[Mapping[str, Any]],
    table: str,
    genesis_prev_hash: str = GENESIS_PREV_HASH,
) -> dict[str, Any]:
    """Rehash a table's rows from i=1 using the prior row's recorded chain_hash.

    Row 0 is hashed against ``genesis_prev_hash``. Every later row uses
    ``rows[i - 1]["chain_hash"]`` as its predecessor, matching the publisher's
    canonical chain rule. Returns the recomputed head, last id, and any
    mismatches between recorded and recomputed chain hashes.
    """
    excludes = EXCLUDE_COLUMNS.get(table, frozenset({"chain_hash"}))
    mismatches: list[int] = []
    expected_hashes: list[str] = []
    for index, row in enumerate(rows):
        prev = genesis_prev_hash if index == 0 else str(rows[index - 1].get("chain_hash", ""))
        expected = canonical_row_hash(prev, row, excludes)
        expected_hashes.append(expected)
        if str(row.get("chain_hash", "")) != expected:
            mismatches.append(index)
    last_id = rows[-1].get("id") if rows else None
    last_hash = str(rows[-1].get("chain_hash", "")) if rows else ""
    return {
        "expected_hashes": expected_hashes,
        "mismatches": mismatches,
        "last_id": last_id,
        "last_chain_hash": last_hash,
        "expected_last_chain_hash": expected_hashes[-1] if expected_hashes else "",
    }


@dataclass(frozen=True)
class Anchor:
    """An off-host anchor record (v1 ``chain-head`` or v2 ``merkle-v2`` shape)."""

    cycle_slug: str
    head_hash: str
    leaf_count: int
    created_at: str
    merkle_root: str
    anchor_sha256: str
    version: int = 1
    ts: str = ""
    table_order: tuple[str, ...] = TABLES
    tables: dict[str, dict[str, Any]] = field(default_factory=dict)
    merkle_root_all: str = ""
    v1_max_id: int | None = None
    source_key: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], *, source_key: str = "") -> "Anchor":
        slug = str(data.get("cycle_slug") or data.get("slug") or "")
        version = int(data.get("version", 1))
        ts = str(data.get("ts") or data.get("created_at") or "")
        tables = data.get("tables") or {}
        events = tables.get("events") or {}
        table_order = tuple(data.get("table_order") or TABLES)
        return cls(
            cycle_slug=slug,
            head_hash=str(data.get("head_hash") or events.get("head_hash") or ""),
            leaf_count=int(data.get("leaf_count", 0)),
            created_at=str(data.get("created_at") or ts),
            merkle_root=str(data.get("merkle_root") or data.get("merkle_root_all") or ""),
            anchor_sha256=str(data.get("anchor_sha256") or ""),
            version=version,
            ts=ts,
            table_order=table_order,
            tables={k: dict(v) for k, v in tables.items()},
            merkle_root_all=str(data.get("merkle_root_all") or ""),
            v1_max_id=int(data["v1_max_id"]) if data.get("v1_max_id") is not None else None,
            source_key=source_key,
        )

    def to_dict(self) -> dict[str, Any]:
        """Canonical payload used to compute ``anchor_sha256`` (excludes the digest)."""
        payload: dict[str, Any] = {
            "cycle_slug": self.cycle_slug,
            "head_hash": self.head_hash,
            "leaf_count": self.leaf_count,
            "created_at": self.created_at,
            "merkle_root": self.merkle_root,
            "version": self.version,
        }
        if self.version == 2:
            payload.update(
                {
                    "ts": self.ts or self.created_at,
                    "table_order": list(self.table_order),
                    "tables": self.tables,
                    "merkle_root_all": self.merkle_root_all,
                }
            )
        return payload


@dataclass(frozen=True)
class LeafSet:
    """The published leaf set paired to an anchor by exact cycle slug."""

    cycle_slug: str
    head_hash: str
    leaf_count: int
    created_at: str
    merkle_root: str
    anchor_sha256: str
    leaves: tuple[str, ...] = ()
    table_rows: dict[str, tuple[dict[str, Any], ...]] = field(default_factory=dict)
    table_leaves: dict[str, tuple[str, ...]] = field(default_factory=dict)
    version: int = 1
    ts: str = ""
    table_order: tuple[str, ...] = TABLES
    tables: dict[str, dict[str, Any]] = field(default_factory=dict)
    merkle_root_all: str = ""
    source_key: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], *, source_key: str = "") -> "LeafSet":
        tables = data.get("tables") or {}
        table_rows = {
            tbl: tuple(dict(row) for row in (data.get("table_rows") or {}).get(tbl, ()))
            for tbl in TABLES
        }
        table_leaves = {
            tbl: tuple(str(h) for h in (data.get("table_leaves") or {}).get(tbl, ()))
            for tbl in TABLES
        }
        return cls(
            cycle_slug=str(data.get("cycle_slug") or data.get("slug") or ""),
            head_hash=str(data.get("head_hash") or ""),
            leaf_count=int(data.get("leaf_count", 0)),
            created_at=str(data.get("created_at") or data.get("ts") or ""),
            merkle_root=str(data.get("merkle_root") or ""),
            anchor_sha256=str(data.get("anchor_sha256") or ""),
            leaves=tuple(str(h) for h in (data.get("leaves") or ())),
            table_rows=table_rows,
            table_leaves=table_leaves,
            version=int(data.get("version", 1)),
            ts=str(data.get("ts") or data.get("created_at") or ""),
            table_order=tuple(data.get("table_order") or TABLES),
            tables={k: dict(v) for k, v in tables.items()},
            merkle_root_all=str(data.get("merkle_root_all") or ""),
            source_key=source_key,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "cycle_slug": self.cycle_slug,
            "head_hash": self.head_hash,
            "leaf_count": self.leaf_count,
            "created_at": self.created_at,
            "merkle_root": self.merkle_root,
            "anchor_sha256": self.anchor_sha256,
            "leaves": list(self.leaves),
            "table_rows": {k: list(v) for k, v in self.table_rows.items()},
            "table_leaves": {k: list(v) for k, v in self.table_leaves.items()},
            "version": self.version,
        }


def compute_anchor_sha256(anchor: Anchor) -> str:
    return canonical_sha256(anchor.to_dict())


@dataclass(frozen=True)
class Check:
    """One verification check with explicit partial/skip semantics."""

    name: str
    status: str  # PASS | WARN | FAIL
    passed: bool
    detail: str
    partial: bool = False
    skip: bool = False


@dataclass(frozen=True)
class VerificationResult:
    checks: tuple[Check, ...]
    score: int
    verdict: str  # PASS | WARN | FAIL
    trust_boundary: str = TRUST_BOUNDARY
    reason_codes: tuple[str, ...] = ()
    cycle_slug: str = ""
    cursor_state: str = "complete"
    anchor_key: str = ""
    leaves_key: str = ""
    prior_head_hash: str | None = None
    expected_head_hash: str | None = None


def _check(name: str, status: str, detail: str, *, skip: bool = False) -> Check:
    return Check(
        name=name,
        status=status,
        passed=status == "PASS",
        detail=detail,
        partial=status == "WARN",
        skip=skip,
    )


def _score(checks: Sequence[Check]) -> int:
    """Deduct points for every WARN or FAIL, normalized over executed checks.

    A WARN always costs at least one point, so a partial verification can never
    display 100. Skipped head-hash verification is therefore reported as WARN
    with a reduced score rather than the historical PASS 100.
    """
    total_weight = sum(CHECK_WEIGHTS.get(c.name, 10) for c in checks)
    if total_weight <= 0:
        return 0
    deduction = 0.0
    for check in checks:
        if check.status == "PASS":
            continue
        normalized = CHECK_WEIGHTS.get(check.name, 10) * 100.0 / total_weight
        deduction += normalized if check.status == "FAIL" else max(1.0, normalized * 0.6)
    score = max(0, 100 - int(round(deduction)))
    if any(c.status != "PASS" for c in checks):
        score = min(score, 99)
    return score


def _verdict(checks: Sequence[Check], score: int) -> str:
    if any(c.status == "FAIL" for c in checks):
        return "FAIL"
    if any(c.status == "WARN" for c in checks) or score < _PASS_THRESHOLD:
        return "WARN"
    return "PASS"


def _parse_timestamp(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def verify(
    anchor: Anchor | None,
    leaf_set: LeafSet | None,
    prior_head_hash: str | None = None,
    expected_head_hash: str | None = None,
    *,
    now: datetime | None = None,
    max_age_seconds: int = 3600,
    require_freshness: bool = False,
    signature_keys: Mapping[str, Any] | None = None,
    signature_verifier: Callable[[Anchor, Mapping[str, Any]], bool] | None = None,
    cursor_drift: bool = False,
    expected_max_id: int | None = None,
) -> VerificationResult:
    """Verify an anchor against its exact cycle-matched leaf set, offline.

    ``signature_keys`` and ``signature_verifier`` are optional: without real
    public verification keys the v2 ``dual-signature`` check is reported as
    WARN/partial rather than claiming cryptographic signature verification.
    """
    if signature_verifier is not None and signature_keys is None:
        signature_keys = {}

    checks: list[Check] = []
    reason_codes: list[str] = []
    is_v2 = bool(anchor is not None and anchor.version == 2)

    if is_v2:
        checks.append(
            _check(
                "anchors-present",
                "PASS",
                "Anchor and leaf-set objects were loaded and parsed.",
            )
        )
        checks.append(
            _check(
                "v2-version",
                "PASS" if tuple(anchor.table_order) == TABLES else "FAIL",
                "Anchor declares v2 with canonical table_order="
                + ",".join(anchor.table_order)
                + "."
                if tuple(anchor.table_order) == TABLES
                else "Anchor table_order does not match canonical five-table order: "
                + ",".join(TABLES)
                + ".",
            )
        )

    if anchor is None or leaf_set is None:
        checks.append(
            _check(
                "cycle-pairing",
                "FAIL",
                "Missing anchor or leaf set; cannot establish cycle pairing.",
            )
        )
        checks.append(
            _check("leaf-set-integrity", "FAIL", "Missing anchor or leaf set.")
        )
        score = _score(checks)
        return VerificationResult(
            checks=tuple(checks),
            score=score,
            verdict=_verdict(checks, score),
            reason_codes=("missing-artifacts",),
            cursor_state="unknown",
        )

    # Pair strictly by exact cycle slug; never pick the newest leaf set by time.
    slug_match = bool(
        anchor.cycle_slug
        and anchor.cycle_slug == leaf_set.cycle_slug
        and _SLUG_RE.match(anchor.cycle_slug)
    )
    if slug_match:
        checks.append(
            _check(
                "cycle-pairing",
                "PASS",
                f"Anchor and leaves share exact cycle slug {anchor.cycle_slug}.",
            )
        )
    else:
        reason_codes.append("cycle-slug-mismatch")
        checks.append(
            _check(
                "cycle-pairing",
                "FAIL",
                f"Anchor slug {anchor.cycle_slug!r} != leaf-set slug "
                f"{leaf_set.cycle_slug!r}; pair strictly by exact cycle slug, "
                "never by newest timestamp.",
            )
        )

    leaves = list(leaf_set.leaves)
    count_ok = bool(leaves) and len(leaves) == anchor.leaf_count
    digest_ok = (
        anchor.anchor_sha256 == compute_anchor_sha256(anchor)
        if anchor.anchor_sha256
        else True
    )
    if count_ok and digest_ok:
        checks.append(
            _check(
                "leaf-set-integrity",
                "PASS",
                f"Leaf set has {len(leaves)} leaves matching anchor.leaf_count; "
                "anchor digest is consistent.",
            )
        )
    else:
        reason_codes.append("leaf-set-integrity-error")
        detail_parts = []
        if not leaves or len(leaves) != anchor.leaf_count:
            detail_parts.append(
                f"leaf count {len(leaves)} != anchor.leaf_count {anchor.leaf_count}"
            )
        if not digest_ok:
            detail_parts.append("anchor_sha256 does not match canonical anchor digest")
        checks.append(
            _check("leaf-set-integrity", "FAIL", "; ".join(detail_parts))
        )

    recomputed_root = merkle_root(leaves)
    root_ok = (
        recomputed_root == anchor.merkle_root
        and recomputed_root == leaf_set.merkle_root
        and bool(anchor.merkle_root)
    )
    checks.append(
        _check(
            "merkle-root",
            "PASS" if root_ok else "FAIL",
            f"Recomputed Merkle root {recomputed_root[:16]}... matches committed root."
            if root_ok
            else f"Recomputed Merkle root {recomputed_root[:16]}... != anchor root "
            f"{str(anchor.merkle_root)[:16]}...; leaf set was altered.",
        )
    )
    if not root_ok:
        reason_codes.append("merkle-root-mismatch")

    # Per-table checks required by the v2 verifier shape.
    if is_v2:
        table_root_failures: list[str] = []
        fingerprint_failures: list[str] = []
        for table in anchor.table_order:
            anchor_table = anchor.tables.get(table, {})
            table_leaves = list(leaf_set.table_leaves.get(table, ()))
            expected_root = str(anchor_table.get("merkle_root", ""))
            expected_fingerprint = str(anchor_table.get("leaf_sha256", ""))
            if not table_leaves or merkle_root(table_leaves) != expected_root:
                table_root_failures.append(table)
            if not table_leaves or leaf_fingerprint(table_leaves) != expected_fingerprint:
                fingerprint_failures.append(table)
        checks.append(
            _check(
                "per-table-merkle-roots",
                "PASS" if not table_root_failures else "FAIL",
                "All declared table Merkle roots recomputed and matched."
                if not table_root_failures
                else "Table Merkle root mismatch for: " + ", ".join(table_root_failures),
            )
        )
        checks.append(
            _check(
                "leaf-set-fingerprints",
                "PASS" if not fingerprint_failures else "FAIL",
                "All table leaf-set fingerprints matched."
                if not fingerprint_failures
                else "Leaf-set fingerprint mismatch for: "
                + ", ".join(fingerprint_failures),
            )
        )
        declared_roots = [
            str(anchor.tables.get(t, {}).get("merkle_root", "")) for t in anchor.table_order
        ]
        recomputed_all = aggregate_merkle_root(declared_roots)
        agg_ok = bool(anchor.merkle_root_all) and recomputed_all == anchor.merkle_root_all
        checks.append(
            _check(
                "aggregate-merkle-root",
                "PASS" if agg_ok else "FAIL",
                "Aggregate merkle_root_all matched table roots."
                if agg_ok
                else "Aggregate merkle_root_all does not match Merkle root over table roots.",
            )
        )
        if table_root_failures or fingerprint_failures or not agg_ok:
            reason_codes.append("v2-root-mismatch")
    else:
        # Legacy/v1 leaf sets can also carry per-table leaf digests.
        legacy_table_leaves = [list(v) for v in leaf_set.table_leaves.values() if v]
        if legacy_table_leaves and merkle_root(leaves) != merkle_root(
            [h for group in legacy_table_leaves for h in group]
        ):
            reason_codes.append("table-leaf-mismatch")

    # Resolve the published cursor before deciding whether head verification can
    # run at all. The historical verifier rehashed rows from i=1, detected
    # last_id != anchor_id, skipped the head comparison, and still reported
    # telemetry-chain PASS with skip=False (score 100).
    anchor_events_id: int | None = expected_max_id
    if anchor_events_id is None:
        raw_id = anchor.tables.get("events", {}).get("max_id")
        if raw_id is None:
            raw_id = anchor.tables.get("events", {}).get("last_id")
        if raw_id is None:
            raw_id = anchor.v1_max_id
        anchor_events_id = int(raw_id) if raw_id is not None else None

    events_rows = leaf_set.table_rows.get("events", ())
    detected_drift = bool(cursor_drift)
    if not detected_drift and events_rows and anchor_events_id is not None:
        last_id = events_rows[-1].get("id")
        if last_id is not None and last_id != anchor_events_id:
            detected_drift = True
    if (
        not detected_drift
        and not events_rows
        and anchor_events_id is not None
        and anchor_events_id > 0
    ):
        events_leaves = leaf_set.table_leaves.get("events", ())
        if events_leaves and len(events_leaves) != anchor_events_id:
            detected_drift = True
    cursor_drift = detected_drift

    # AUDIT FIX: skipped head-hash verification is NEVER a PASS.
    # Cursor drift or missing prior head hash forces head verification to be
    # skipped; telemetry-chain must be WARN / partial with passed=False and
    # partial=True, and the score must be reduced.
    prior_hash = prior_head_hash or expected_head_hash
    head_can_be_verified = prior_hash is not None and not cursor_drift
    if not head_can_be_verified:
        drift_reason = "cursor-drift" if cursor_drift else "missing-prior-head"
        reason_codes.append(drift_reason)
        reason_codes.append("head-check-skipped")
        skip_detail = (
            "cursor drift: head check skipped; telemetry-chain is partial, not a pass"
            if cursor_drift
            else "missing prior head hash: head check skipped; "
            "telemetry-chain is partial, not a pass"
        )
        checks.append(
            _check("head-hash-chain", "WARN", skip_detail, skip=True)
        )
        checks.append(
            _check("telemetry-chain", "WARN", skip_detail, skip=True)
        )
    else:
        derived_head = derive_head_hash(prior_head_hash, recomputed_root)
        head_ok = derived_head == anchor.head_hash and (
            expected_head_hash is None or expected_head_hash == anchor.head_hash
        )
        if head_ok:
            checks.append(
                _check(
                    "head-hash-chain",
                    "PASS",
                    f"Head hash {anchor.head_hash[:16]}... chains to prior head "
                    "and recomputed Merkle root.",
                )
            )
        else:
            reason_codes.append("head-hash-mismatch")
            checks.append(
                _check(
                    "head-hash-chain",
                    "FAIL",
                    "Anchor head hash does not chain to prior head hash and "
                    "recomputed Merkle root.",
                )
            )

        # Canonical per-table row chain rehash (i=1 uses rows[i-1]["chain_hash"]).
        chain_errors: list[str] = []
        anchor_head = (
            anchor.tables.get("events", {}).get("head_hash") or anchor.head_hash
        )
        for table, rows in leaf_set.table_rows.items():
            if not rows:
                continue
            result = recompute_table_chain(rows, table)
            if result["mismatches"]:
                chain_errors.append(
                    f"{table}: canonical row chain mismatch at row(s) "
                    + ",".join(str(i) for i in result["mismatches"])
                )
            if table == "events":
                if anchor_head and result["last_chain_hash"] != anchor_head:
                    chain_errors.append(
                        "events terminal chain_hash != anchor head_hash"
                    )
                if result["expected_last_chain_hash"] != result["last_chain_hash"]:
                    chain_errors.append("events chain_hash does not equal canonical rehash")

        if chain_errors:
            reason_codes.append("chain-error")
            checks.append(
                _check("telemetry-chain", "FAIL", "; ".join(chain_errors))
            )
        else:
            checks.append(
                _check(
                    "telemetry-chain",
                    "PASS",
                    "Canonical row chains and head-hash continuity verified.",
                )
            )

    # Honest dual-signature modeling: never claim RSA / ML-DSA-65 verification
    # without actual key material and a caller-provided verifier.
    if is_v2:
        if signature_verifier is None or signature_keys is None:
            reason_codes.append("signature-material-absent")
            checks.append(
                _check(
                    "dual-signature",
                    "WARN",
                    "signature material not provided; integrity verified from S3 anchor only",
                    skip=True,
                )
            )
        else:
            sig_ok = bool(signature_verifier(anchor, signature_keys))
            checks.append(
                _check(
                    "dual-signature",
                    "PASS" if sig_ok else "FAIL",
                    "Both RSA and ML-DSA-65 anchor signatures verified."
                    if sig_ok
                    else "Dual signature verification failed.",
                )
            )
            if not sig_ok:
                reason_codes.append("dual-signature-invalid")

    # Freshness is optional; with clock context it is checked, and when
    # explicitly required without clock context it is WARN/partial.
    if now is not None:
        created = _parse_timestamp(anchor.created_at or anchor.ts)
        if created is None:
            checks.append(
                _check("freshness", "FAIL", "Anchor created_at is not a valid timestamp.")
            )
            reason_codes.append("invalid-timestamp")
        else:
            age = abs((now - created).total_seconds())
            fresh = age <= max_age_seconds
            checks.append(
                _check(
                    "freshness",
                    "PASS" if fresh else "FAIL",
                    f"Anchor age {int(age)}s within {max_age_seconds}s bound."
                    if fresh
                    else f"Anchor age {int(age)}s exceeds {max_age_seconds}s bound.",
                )
            )
            if not fresh:
                reason_codes.append("stale-anchor")
    elif require_freshness:
        reason_codes.append("no-clock-context")
        checks.append(
            _check(
                "freshness",
                "WARN",
                "No clock context supplied; freshness could not be evaluated.",
                skip=True,
            )
        )

    score = _score(checks)
    verdict = _verdict(checks, score)
    if verdict != "PASS":
        cursor_state = "partial" if verdict == "WARN" else "failed"
    else:
        cursor_state = "complete"
    return VerificationResult(
        checks=tuple(checks),
        score=score,
        verdict=verdict,
        reason_codes=tuple(dict.fromkeys(reason_codes)),
        cycle_slug=anchor.cycle_slug,
        cursor_state=cursor_state,
        anchor_key=anchor.source_key,
        leaves_key=leaf_set.source_key,
        prior_head_hash=prior_head_hash,
        expected_head_hash=expected_head_hash,
    )
