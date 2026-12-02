"""Rigorous evaluation: grouped CV over repositories, cluster bootstrap CIs, confound baselines.

Repositories are the unit of resampling because commits within a repo are not independent.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Callable, Dict, List, Mapping, Sequence, Tuple

from .baselines import BASELINES
from .dataset import ChangeSample
from .features import extract_features
from .metrics import average_precision, recall_at_fraction


def drop_censored(samples: Sequence[ChangeSample]) -> List[ChangeSample]:
    """Remove commits newer than the repo's newest positive.

    A commit can only be labeled positive once a fix lands after it. Recent commits are
    unlabeled by construction, so keeping them as negatives rewards models that learn "old = risky".
    """
    newest = {}
    for s in samples:
        if s.label:
            newest[s.repo] = max(newest.get(s.repo, 0), s.timestamp)
    return [s for s in samples if s.timestamp <= newest.get(s.repo, 0)]


def grouped_folds(samples: Sequence[ChangeSample], k: int, seed: int) -> List[List[str]]:
    repos = sorted({s.repo for s in samples})
    random.Random(seed).shuffle(repos)
    return [repos[i::k] for i in range(k)]


def age_score(samples: Sequence[ChangeSample]) -> List[float]:
    """Confound baseline: older commit within its repo = riskier. Uses no code at all."""
    span: Dict[str, Tuple[int, int]] = {}
    for s in samples:
        lo, hi = span.get(s.repo, (s.timestamp, s.timestamp))
        span[s.repo] = (min(lo, s.timestamp), max(hi, s.timestamp))
    return [1 - (s.timestamp - span[s.repo][0]) / max(1, span[s.repo][1] - span[s.repo][0]) for s in samples]


@dataclass(frozen=True)
class RepoResult:
    repo: str
    n: int
    positives: int
    pr_auc: Dict[str, float]
    recall20: Dict[str, float]


def _per_repo(samples, scores_by_scorer: Mapping[str, Sequence[float]]) -> List[RepoResult]:
    out = []
    for repo in sorted({s.repo for s in samples}):
        idx = [i for i, s in enumerate(samples) if s.repo == repo]
        labels = [samples[i].label for i in idx]
        if sum(labels) < 3 or sum(labels) == len(labels):
            continue
        out.append(
            RepoResult(
                repo, len(idx), sum(labels),
                {k: average_precision(labels, [v[i] for i in idx]) for k, v in scores_by_scorer.items()},
                {k: recall_at_fraction(labels, [v[i] for i in idx], 0.2) for k, v in scores_by_scorer.items()},
            )
        )
    return out


def cross_validate(
    samples: Sequence[ChangeSample], k: int = 5, seed: int = 0, fit_predict: Callable = None
) -> List[RepoResult]:
    """Every repo is scored by a model that never saw it. Returns per-repo results for all scorers."""
    from .model import RiskModel

    fit_predict = fit_predict or (lambda tr, te: RiskModel(seed=seed).fit(tr, platt=False).predict_proba(te))
    feats = {id(s): extract_features(s.file_diffs) for s in samples}
    results: List[RepoResult] = []
    for held in grouped_folds(samples, k, seed):
        held_set = set(held)
        train = [s for s in samples if s.repo not in held_set]
        test = [s for s in samples if s.repo in held_set]
        scores = {"model": fit_predict(train, test), "age": age_score(test)}
        for name, fn in BASELINES.items():
            scores[name] = [fn(feats[id(s)]) for s in test]
        results += _per_repo(test, scores)
    return results


def _mean(xs: Sequence[float]) -> float:
    return sum(xs) / len(xs)


def cluster_bootstrap(
    results: Sequence[RepoResult], metric: str, a: str, b: str = None, n: int = 4000, seed: int = 0
) -> Tuple[float, float, float]:
    """Mean of scorer `a` (or a-b paired difference) with a 95% CI, resampling repositories."""
    getter = lambda r: getattr(r, metric)[a] - (getattr(r, metric)[b] if b else 0.0)
    vals = [getter(r) for r in results]
    rng = random.Random(seed)
    boots = sorted(_mean([vals[rng.randrange(len(vals))] for _ in vals]) for _ in range(n))
    return _mean(vals), boots[int(0.025 * n)], boots[int(0.975 * n) - 1]


def summarize(results: Sequence[RepoResult]) -> Dict[str, object]:
    scorers = list(results[0].pr_auc)
    base = _mean([r.positives / r.n for r in results])
    out: Dict[str, object] = {"n_repos": len(results), "mean_base_rate": base, "scorers": {}, "paired_vs_model": {}}
    for sc in scorers:
        out["scorers"][sc] = {
            m: dict(zip(("mean", "lo", "hi"), cluster_bootstrap(results, m, sc))) for m in ("pr_auc", "recall20")
        }
    for sc in scorers:
        if sc != "model":
            out["paired_vs_model"][sc] = {
                m: dict(zip(("diff", "lo", "hi"), cluster_bootstrap(results, m, "model", sc))) for m in ("pr_auc", "recall20")
            }
    out["repos_model_beats"] = {
        sc: sum(r.pr_auc["model"] > r.pr_auc[sc] for r in results) for sc in scorers if sc != "model"
    }
    return out


MAX_GAP_SECONDS = 90 * 86400


def time_matched(
    samples: Sequence[ChangeSample], ratio: int = 5, seed: int = 0, max_gap: int = MAX_GAP_SECONDS
) -> List[ChangeSample]:
    """Pair each positive with its `ratio` nearest-in-time negatives from the same repo.

    Removes the age confound: SZZ positives are old commits whose lines survived until a fix, so
    "older" alone predicts the label. Matches must fall within `max_gap` seconds (a caliper);
    positives without `ratio` such negatives are dropped rather than matched to distant commits.
    """
    rng = random.Random(seed)
    by_repo: Dict[str, List[ChangeSample]] = {}
    for s in samples:
        by_repo.setdefault(s.repo, []).append(s)
    out: List[ChangeSample] = []
    for group in by_repo.values():
        pos = [s for s in group if s.label]
        neg = sorted((s for s in group if not s.label), key=lambda s: s.timestamp)
        rng.shuffle(pos)
        taken = set()
        keys = [s.timestamp for s in neg]
        import bisect

        for p in pos:
            i = bisect.bisect_left(keys, p.timestamp)
            lo, hi, picked = i - 1, i, []
            while len(picked) < ratio and (lo >= 0 or hi < len(neg)):
                cand = []
                if lo >= 0:
                    cand.append((abs(keys[lo] - p.timestamp), lo))
                if hi < len(neg):
                    cand.append((abs(keys[hi] - p.timestamp), hi))
                gap, j = min(cand)
                if gap > max_gap:
                    break
                if j == lo:
                    lo -= 1
                else:
                    hi += 1
                if j not in taken:
                    taken.add(j)
                    picked.append(neg[j])
            if len(picked) < ratio:
                for n in picked:
                    taken.discard(neg.index(n))
                continue
            out.append(p)
            out += picked
    return out
