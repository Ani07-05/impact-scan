"""Train, calibrate and evaluate a RiskModel with repository-disjoint splits."""

from __future__ import annotations

import hashlib
import random
from typing import Any, Dict, List, Sequence, Tuple

from .baselines import BASELINES
from .bench import evaluate_scores
from .conformal import coverage_report
from .dataset import ChangeSample
from .features import extract_features
from .evaluate import cross_validate, summarize, time_matched
from .model import RiskModel
from .robustness import evaluate as evaluate_robustness


MATCH_RATIO = 5


def split_by_repo(
    samples: Sequence[ChangeSample], cal_fraction: float = 0.15, test_fraction: float = 0.2, seed: int = 0
) -> Tuple[List[ChangeSample], List[ChangeSample], List[ChangeSample]]:
    """Whole repos go to exactly one of train / calibration / test, so no repo leaks across."""
    repos = sorted({s.repo for s in samples})
    random.Random(seed).shuffle(repos)
    n_test = max(1, round(len(repos) * test_fraction))
    n_cal = max(1, round(len(repos) * cal_fraction))
    test_r, cal_r = set(repos[:n_test]), set(repos[n_test : n_test + n_cal])
    pick = lambda keep: [s for s in samples if keep(s.repo)]
    return pick(lambda r: r not in test_r | cal_r), pick(lambda r: r in cal_r), pick(lambda r: r in test_r)


def corpus_fingerprint(samples: Sequence[ChangeSample]) -> str:
    h = hashlib.sha256()
    for s in sorted(samples, key=lambda s: (s.repo, s.commit_sha)):
        h.update(f"{s.repo}:{s.commit_sha}:{s.label}\n".encode())
    return h.hexdigest()


def _heuristic_metrics(test: Sequence[ChangeSample]) -> Dict[str, Dict[str, float]]:
    feats = [extract_features(s.file_diffs) for s in test]
    return {name: evaluate_scores(test, [fn(f) for f in feats]) for name, fn in BASELINES.items()}


def train_and_evaluate(
    samples: Sequence[ChangeSample], alpha: float = 0.1, seed: int = 0, cv_folds: int = 0
) -> Tuple[RiskModel, Dict[str, Any]]:
    """Time-matched training and evaluation. `cv_folds` > 0 adds grouped CV with bootstrap CIs to the card."""
    samples = time_matched(samples, MATCH_RATIO, seed)
    train, cal, test = split_by_repo(samples, seed=seed)
    for name, part in (("train", train), ("calibration", cal), ("test", test)):
        if len({s.label for s in part}) < 2:
            raise ValueError(f"{name} split has a single class; need more repos or positives")

    model = RiskModel(seed=seed).fit(train)
    model.calibrate_conformal(cal, alpha)
    probs = model.predict_proba(test)
    thresholds = {int(k): v for k, v in model.state["conformal"]["thresholds"].items()}
    positives = [s.file_diffs for s in test if s.label]
    card = {
        "corpus_sha256": corpus_fingerprint(samples),
        "n_samples": len(samples),
        "n_positive": sum(s.label for s in samples),
        "repos": {"train": sorted({s.repo for s in train}), "calibration": sorted({s.repo for s in cal}),
                  "test": sorted({s.repo for s in test})},
        "alpha": alpha,
        "design": f"time-matched controls, {MATCH_RATIO} negatives per positive; chance PR-AUC = {1 / (1 + MATCH_RATIO):.3f}",
        "cross_validation": summarize(cross_validate(samples, cv_folds, seed)) if cv_folds else None,
        "metrics_unseen_repos": {"model": evaluate_scores(test, probs), **_heuristic_metrics(test)},
        "conformal": coverage_report([s.label for s in test], probs, thresholds),
        "robustness": evaluate_robustness(model, positives) if positives else {},
        "limitations": [
            "Scores are relative: the model is trained with 1 positive per "
            f"{MATCH_RATIO} matched negatives, so a score is not the probability a real commit is vulnerable.",
            "Commit age alone predicts SZZ labels when negatives are sampled from different periods; "
            "this design removes that confound (age baseline scores at chance).",
            "Labels are weak: SZZ blame from advisory fix commits; negatives include undiscovered vulnerabilities.",
            "Scores rank changes for review. They are not a vulnerability detector.",
            "Trained on public Python/JS repositories with published advisories; may not transfer to other languages or private code.",
        ],
    }
    return model, card
