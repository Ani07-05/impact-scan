"""Class-conditional (Mondrian) split conformal abstention for a binary risk score.

Nonconformity of label k is 1 - P(k). Per-class thresholds give a prediction set with
>= 1 - alpha coverage *within each class*, which matters at ~1% positive rates where
marginal coverage would hide recall loss on the rare class.
"""

from __future__ import annotations

import math
from typing import Dict, Sequence


def _quantile(scores: Sequence[float], alpha: float) -> float:
    if not scores:
        return 1.0
    ordered = sorted(scores)
    rank = math.ceil((len(ordered) + 1) * (1 - alpha))
    return 1.0 if rank > len(ordered) else ordered[rank - 1]


def class_conditional_thresholds(labels: Sequence[int], p_vuln: Sequence[float], alpha: float) -> Dict[int, float]:
    return {
        k: _quantile([1 - (p if k == 1 else 1 - p) for y, p in zip(labels, p_vuln) if y == k], alpha)
        for k in (0, 1)
    }


def prediction_set(p_vuln: float, thresholds: Dict[int, float]) -> set:
    return {k for k in (0, 1) if 1 - (p_vuln if k == 1 else 1 - p_vuln) <= thresholds[k]}


def decide(p_vuln: float, thresholds: Dict[int, float]) -> str:
    """`high` if only 'vulnerable' is plausible, `low` if only 'clean', else `uncertain`."""
    pred = prediction_set(p_vuln, thresholds)
    if pred == {1}:
        return "high"
    if pred == {0}:
        return "low"
    return "uncertain"


def coverage_report(labels: Sequence[int], p_vuln: Sequence[float], thresholds: Dict[int, float]) -> Dict[str, float]:
    """Empirical per-class coverage and abstention rate on a held-out set."""
    out: Dict[str, float] = {}
    for k in (0, 1):
        idx = [i for i, y in enumerate(labels) if y == k]
        out[f"coverage_class{k}"] = (
            sum(k in prediction_set(p_vuln[i], thresholds) for i in idx) / len(idx) if idx else float("nan")
        )
    decisions = [decide(p, thresholds) for p in p_vuln]
    out["abstain_rate"] = decisions.count("uncertain") / len(decisions) if decisions else 0.0
    return out
