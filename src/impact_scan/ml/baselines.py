"""Heuristic scorers the learned models must beat. Higher score = riskier."""

from __future__ import annotations

import math
from typing import Callable, Dict, Mapping

Scorer = Callable[[Mapping[str, float]], float]


def churn_score(f: Mapping[str, float]) -> float:
    return math.log1p(f["churn"])


def keyword_score(f: Mapping[str, float]) -> float:
    return f["api_total_added"] + f["sensitive_path_files"] + f["sanitizer_removed"]


BASELINES: Dict[str, Scorer] = {
    "churn": churn_score,
    "keyword": keyword_score,
}
