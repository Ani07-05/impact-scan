"""Score git changes: probability, abstention decision, category, and the hunks that drive the score."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import List, Sequence, Tuple

from .diff import FileDiff, Hunk, parse_unified_diff
from .features import extract_features, risk_category
from .mine import MAX_DIFF_BYTES, _git
from .model import RiskModel

MAX_HUNKS_EXPLAINED = 25


@dataclass(frozen=True)
class HunkRisk:
    path: str
    line: int
    influence: float
    snippet: str


@dataclass(frozen=True)
class ChangeRisk:
    sha: str
    subject: str
    author: str
    probability: float
    decision: str
    category: str
    reasons: Tuple[Tuple[str, float], ...]
    hunks: Tuple[HunkRisk, ...]
    lines_changed: int


@dataclass(frozen=True)
class Change:
    sha: str
    subject: str
    author: str
    diffs: Tuple[FileDiff, ...]


def read_changes(repo: Path, rev_range: str, limit: int = 200) -> List[Change]:
    log = _git(repo, "log", "--no-merges", f"-n{limit}", "--format=%H%x00%an%x00%s", rev_range)
    changes = []
    for line in log.splitlines():
        sha, author, subject = line.split("\0", 2)
        try:
            diff = _git(repo, "show", "--format=", "--no-color", sha)
        except subprocess.CalledProcessError:
            continue
        if diff and len(diff) <= MAX_DIFF_BYTES:
            changes.append(Change(sha, subject, author, tuple(parse_unified_diff(diff))))
    return changes


def _without_hunk(diffs: Sequence[FileDiff], file_idx: int, hunk_idx: int) -> List[FileDiff]:
    out = []
    for i, d in enumerate(diffs):
        hunks = tuple(h for j, h in enumerate(d.hunks) if not (i == file_idx and j == hunk_idx))
        if hunks:
            out.append(FileDiff(d.path, hunks))
    return out


def _snippet(h: Hunk, width: int = 100) -> str:
    text = h.added[0][1].strip() if h.added else (h.removed[0].strip() if h.removed else "")
    return text if len(text) <= width else text[: width - 3] + "..."


def explain_hunks(model: RiskModel, diffs: Sequence[FileDiff], base_p: float, top: int) -> Tuple[HunkRisk, ...]:
    """Occlusion attribution: how much does the score drop when one hunk is removed."""
    slots = sorted(
        ((i, j) for i, d in enumerate(diffs) for j in range(len(d.hunks))),
        key=lambda ij: -(len(diffs[ij[0]].hunks[ij[1]].added) + len(diffs[ij[0]].hunks[ij[1]].removed)),
    )[:MAX_HUNKS_EXPLAINED]
    if len(slots) < 2:
        return tuple(
            HunkRisk(diffs[i].path, diffs[i].hunks[j].new_start, base_p, _snippet(diffs[i].hunks[j])) for i, j in slots
        )
    without = model.predict_proba_diffs([_without_hunk(diffs, i, j) for i, j in slots])
    ranked = sorted(zip(slots, without), key=lambda t: -(base_p - t[1]))[:top]
    return tuple(
        HunkRisk(diffs[i].path, diffs[i].hunks[j].new_start, base_p - p, _snippet(diffs[i].hunks[j]))
        for (i, j), p in ranked
    )


def score_changes(model: RiskModel, changes: Sequence[Change], top_hunks: int = 3) -> List[ChangeRisk]:
    if not changes:
        return []
    probs = model.predict_proba_diffs([c.diffs for c in changes])
    decisions = model.decide(probs)
    results = []
    for c, p, decision in zip(changes, probs, decisions):
        feats = extract_features(c.diffs)
        results.append(
            ChangeRisk(
                sha=c.sha, subject=c.subject, author=c.author, probability=p, decision=decision,
                category=risk_category(feats),
                reasons=tuple(model.explain_diffs(c.diffs)),
                hunks=explain_hunks(model, c.diffs, p, top_hunks) if decision != "low" else (),
                lines_changed=int(feats["churn"]),
            )
        )
    return sorted(results, key=lambda r: -r.probability)
