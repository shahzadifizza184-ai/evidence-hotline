from __future__ import annotations

import pytest

from evidence_hotline.verifier import SLUGS, compute_verdict, narrate_verdict


def test_all_clean_fixtures_score_100_pass() -> None:
    for cycle in SLUGS:
        verdict = compute_verdict(cycle, tampered=False)
        assert verdict["score"] == 100
        assert verdict["verdict"] == "PASS"
        assert verdict["failed_checks"] == []
        assert "status=OK (clean)" in verdict["host_console"]


def test_tampered_cyc003_scores_58_fail_with_two_named_checks() -> None:
    verdict = compute_verdict("cyc-003", tampered=True)
    assert verdict["score"] == 58
    assert verdict["verdict"] == "FAIL"
    assert verdict["failed_checks"] == ["merkle-root", "head-hash-chain"]
    assert verdict["merkle_root"] != verdict["recomputed_merkle_root"]
    assert "status=OK (clean)" in verdict["host_console"]


def test_narration_covers_scores_and_plain_english() -> None:
    clean = narrate_verdict(compute_verdict("cyc-003", tampered=False))
    tampered = narrate_verdict(compute_verdict("cyc-003", tampered=True))
    assert "100" in clean and "PASS" in clean and "Trust boundary" in clean
    for phrase in ("58", "FAIL", "100 to 58", "merkle-root", "head-hash-chain", "plain English"):
        assert phrase in tampered


def test_unknown_cycle_is_rejected() -> None:
    with pytest.raises(ValueError, match="Unknown synthetic cycle"):
        compute_verdict("cyc-999")
