from vaultproxy.detectors import Span


def _sort_key(s: Span) -> tuple[int, int, float, int, int, str]:
    """Deterministic descending priority sort key.

    1. source=='rule' beats non-rule ('gemma', etc.)
    2. longer span wins
    3. higher confidence score wins
    4. deterministic tie-breakers: earlier start, earlier end, type name
    """
    return (
        -(1 if s.source == "rule" else 0),
        -(s.end - s.start),
        -s.score,
        s.start,
        s.end,
        s.type,
    )


def merge_spans(spans: list[Span]) -> list[Span]:
    """Merge overlapping spans without dropping uncovered characters.

    Priority (descending): source=='rule' > longer span > higher score, with
    deterministic tie-breakers on (start, end, type).

    Higher-priority spans are kept intact. Any lower-priority span that
    partially overlaps or surrounds an already-kept span has the covered
    intervals subtracted; its uncovered fragments are retained so every
    character covered by any input span remains masked.

    Guarantees:
    - Output spans never overlap each other.
    - Every character covered by any input span is covered by an output span.
    - Output is deterministic regardless of input list order.
    """
    if not spans:
        return []

    candidates = sorted(
        (s for s in spans if s.start < s.end),
        key=_sort_key,
    )

    result: list[Span] = []
    for curr in candidates:
        fragments: list[tuple[int, int]] = [(curr.start, curr.end)]
        for kept in result:
            next_fragments: list[tuple[int, int]] = []
            for f_start, f_end in fragments:
                if kept.end <= f_start or kept.start >= f_end:
                    next_fragments.append((f_start, f_end))
                else:
                    if f_start < kept.start:
                        next_fragments.append((f_start, kept.start))
                    if kept.end < f_end:
                        next_fragments.append((kept.end, f_end))
            fragments = next_fragments
            if not fragments:
                break
        for f_start, f_end in fragments:
            result.append(
                Span(
                    start=f_start,
                    end=f_end,
                    type=curr.type,
                    source=curr.source,
                    score=curr.score,
                )
            )

    return sorted(result, key=lambda s: (s.start, s.end))
