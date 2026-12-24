"""Regression tests for Issue 2: overlapping spans must not leave characters unmasked."""

from __future__ import annotations

import itertools
import random

from vaultproxy.detectors import Span
from vaultproxy.merge import merge_spans
from vaultproxy.vault import RequestVault


def _covered_indices(spans: list[Span]) -> set[int]:
    out: set[int] = set()
    for s in spans:
        out.update(range(s.start, s.end))
    return out


def _assert_non_overlapping(spans: list[Span]) -> None:
    for i, a in enumerate(spans):
        assert a.start < a.end
        for b in spans[i + 1 :]:
            assert not (a.start < b.end and a.end > b.start), f"Overlap: {a} vs {b}"


def test_partial_overlap_gemma_address_and_rule_mobile_masks_all_chars() -> None:
    text = "Call 9876543210 MG Road Bengaluru 560001"
    # Rule MOBILE covers "9876543210" [5, 15)
    # Gemma ADDRESS partially overlaps and extends across "43210 MG Road Bengaluru 560001" [10, 40)
    rule_mobile = Span(start=5, end=15, type="MOBILE", source="rule", score=1.0)
    gemma_addr = Span(start=10, end=40, type="ADDRESS", source="gemma", score=0.9)

    merged = merge_spans([gemma_addr, rule_mobile])
    _assert_non_overlapping(merged)
    assert _covered_indices(merged) == _covered_indices([gemma_addr, rule_mobile])
    # Rule span stays intact
    assert Span(start=5, end=15, type="MOBILE", source="rule", score=1.0) in merged

    masked = RequestVault().mask_text(text, merged)
    assert "9876543210" not in masked
    assert "MG Road Bengaluru 560001" not in masked
    assert "[MOBILE_1]" in masked


def test_nested_overlap_rule_inside_gemma_address_masks_outer_segments() -> None:
    text = "Flat 4B 9876543210 Indiranagar Bengaluru"
    gemma_addr = Span(start=0, end=len(text), type="ADDRESS", source="gemma", score=0.85)
    rule_mobile = Span(start=8, end=18, type="MOBILE", source="rule", score=1.0)

    merged = merge_spans([gemma_addr, rule_mobile])
    _assert_non_overlapping(merged)
    assert _covered_indices(merged) == set(range(0, len(text)))
    assert rule_mobile in merged

    masked = RequestVault().mask_text(text, merged)
    assert "Flat 4B" not in masked
    assert "9876543210" not in masked
    assert "Indiranagar Bengaluru" not in masked


def test_merge_spans_deterministic_across_permutations_and_random_inputs() -> None:
    base = [
        Span(0, 6, "A", "rule", 1.0),
        Span(4, 12, "B", "gemma", 0.9),
        Span(10, 19, "C", "rule", 0.8),
        Span(2, 16, "D", "gemma", 0.7),
    ]
    baseline = merge_spans(base)
    _assert_non_overlapping(baseline)
    assert _covered_indices(baseline) == _covered_indices(base)
    for perm in itertools.permutations(base):
        assert merge_spans(list(perm)) == baseline

    rng = random.Random(42)
    for _ in range(100):
        spans = [
            Span(
                start := rng.randint(0, 30),
                start + rng.randint(1, 12),
                rng.choice(["PAN", "MOBILE", "ADDRESS", "NAME"]),
                rng.choice(["rule", "gemma"]),
                round(rng.random(), 2),
            )
            for _ in range(rng.randint(2, 8))
        ]
        out = merge_spans(spans)
        _assert_non_overlapping(out)
        assert _covered_indices(out) == _covered_indices(spans)
