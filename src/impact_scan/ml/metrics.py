"""Ranking metrics for change prioritization. Pure, no numpy."""

from __future__ import annotations

from typing import Sequence


def _order(scores: Sequence[float]) -> list:
    return sorted(range(len(scores)), key=lambda i: -scores[i])


def average_precision(labels: Sequence[int], scores: Sequence[float]) -> float:
    positives = sum(labels)
    if positives == 0:
        return 0.0
    hits = 0
    total = 0.0
    for rank, i in enumerate(_order(scores), start=1):
        if labels[i]:
            hits += 1
            total += hits / rank
    return total / positives


def recall_at_fraction(labels: Sequence[int], scores: Sequence[float], fraction: float) -> float:
    """Share of vulnerable changes found when reviewing the top `fraction` of changes."""
    positives = sum(labels)
    if positives == 0:
        return 0.0
    k = max(1, int(round(len(labels) * fraction)))
    return sum(labels[i] for i in _order(scores)[:k]) / positives


def effort_aware_recall(
    labels: Sequence[int], scores: Sequence[float], efforts: Sequence[float], budget_fraction: float = 0.2
) -> float:
    """Recall within a review budget measured in changed LOC, riskiest-per-line first."""
    positives = sum(labels)
    total_effort = sum(efforts)
    if positives == 0 or total_effort == 0:
        return 0.0
    density = [s / max(e, 1.0) for s, e in zip(scores, efforts)]
    budget = budget_fraction * total_effort
    spent = 0.0
    found = 0
    for i in _order(density):
        spent += efforts[i]
        if spent > budget:
            break
        found += labels[i]
    return found / positives


def reciprocal_rank(relevant: Sequence[int], scores: Sequence[float]) -> float:
    """1/rank of the first relevant item. Line-level explanation metric (MRR over samples)."""
    for rank, i in enumerate(_order(scores), start=1):
        if relevant[i]:
            return 1.0 / rank
    return 0.0
