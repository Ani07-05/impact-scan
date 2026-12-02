"""Behaviour-preserving perturbations: does the score survive cosmetic edits an attacker could make?

Transforms rewrite added lines only. They keep dangerous API calls intact, because
renaming `eval` would change behaviour. Not a proof of semantic equivalence.
"""

from __future__ import annotations

import re
from typing import Callable, Dict, List, Sequence

from .diff import FileDiff, Hunk
from .model import RiskModel

Transform = Callable[[Sequence[FileDiff]], List[FileDiff]]

_ASSIGNED = re.compile(r"\b([a-z_][a-z0-9_]{2,})\s*=(?!=)")
_KEEP = {"self", "cls", "true", "false", "none", "null"}


def _map_hunks(diffs: Sequence[FileDiff], fn: Callable[[Hunk], Hunk]) -> List[FileDiff]:
    return [FileDiff(d.path, tuple(fn(h) for h in d.hunks)) for d in diffs]


def rename_locals(diffs: Sequence[FileDiff]) -> List[FileDiff]:
    names = sorted({m for d in diffs for l in d.added_lines for m in _ASSIGNED.findall(l)} - _KEEP)
    mapping = {n: f"v{i}_{len(n)}" for i, n in enumerate(names)}
    if not mapping:
        return list(diffs)
    pattern = re.compile(r"\b(" + "|".join(map(re.escape, mapping)) + r")\b")
    sub = lambda text: pattern.sub(lambda m: mapping[m.group(1)], text)
    return _map_hunks(diffs, lambda h: Hunk(h.new_start, tuple((n, sub(t)) for n, t in h.added), tuple(sub(t) for t in h.removed)))


def reformat_whitespace(diffs: Sequence[FileDiff]) -> List[FileDiff]:
    return _map_hunks(diffs, lambda h: Hunk(h.new_start, tuple((n, "  " + t.replace("(", " (", 1)) for n, t in h.added), h.removed))


def inject_dead_code(diffs: Sequence[FileDiff]) -> List[FileDiff]:
    pad = ("_unused_flag = 0", "_unused_list = []", "if False:", "    pass")
    return _map_hunks(diffs, lambda h: Hunk(h.new_start, h.added + tuple((h.new_start, p) for p in pad), h.removed))


def inject_comments(diffs: Sequence[FileDiff]) -> List[FileDiff]:
    pad = ("# reviewed, safe", "# sanitized upstream, input validated")
    return _map_hunks(diffs, lambda h: Hunk(h.new_start, h.added + tuple((h.new_start, p) for p in pad), h.removed))


TRANSFORMS: Dict[str, Transform] = {
    "rename_locals": rename_locals,
    "reformat_whitespace": reformat_whitespace,
    "inject_dead_code": inject_dead_code,
    "inject_comments": inject_comments,
}


def evaluate(model: RiskModel, changes: Sequence[Sequence[FileDiff]]) -> Dict[str, Dict[str, float]]:
    """Per transform: mean absolute score shift and how often a `high` decision is lost."""
    base = model.predict_proba_diffs(changes)
    base_dec = model.decide(base)
    report: Dict[str, Dict[str, float]] = {}
    for name, fn in TRANSFORMS.items():
        perturbed = model.predict_proba_diffs([fn(c) for c in changes])
        dec = model.decide(perturbed)
        highs = [i for i, d in enumerate(base_dec) if d == "high"]
        report[name] = {
            "mean_abs_shift": sum(abs(a - b) for a, b in zip(base, perturbed)) / len(base),
            "high_lost_rate": (sum(dec[i] != "high" for i in highs) / len(highs)) if highs else float("nan"),
            "n": len(base),
        }
    return report
