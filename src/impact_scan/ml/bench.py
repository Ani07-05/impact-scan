"""Benchmark harness: `python -m impact_scan.ml.bench data.jsonl`."""

from __future__ import annotations

import argparse
import json
from typing import Dict, Sequence

from .baselines import BASELINES
from .dataset import ChangeSample, leave_repo_out, load_jsonl
from .features import extract_features
from .metrics import average_precision, effort_aware_recall, recall_at_fraction


def evaluate_scorer(samples: Sequence[ChangeSample], scorer) -> Dict[str, float]:
    feats = [extract_features(s.file_diffs) for s in samples]
    labels = [s.label for s in samples]
    scores = [scorer(f) for f in feats]
    efforts = [f["churn"] for f in feats]
    return {
        "n": len(samples),
        "positives": sum(labels),
        "pr_auc": average_precision(labels, scores),
        "recall@20%": recall_at_fraction(labels, scores, 0.2),
        "recall@20%LOC": effort_aware_recall(labels, scores, efforts, 0.2),
    }


def evaluate_scores(samples: Sequence[ChangeSample], scores: Sequence[float]) -> Dict[str, float]:
    labels = [s.label for s in samples]
    efforts = [extract_features(s.file_diffs)["churn"] for s in samples]
    return {
        "n": len(samples),
        "positives": sum(labels),
        "pr_auc": average_precision(labels, scores),
        "recall@20%": recall_at_fraction(labels, scores, 0.2),
        "recall@20%LOC": effort_aware_recall(labels, scores, efforts, 0.2),
    }


def run(samples: Sequence[ChangeSample], with_model: bool = False) -> Dict[str, Dict[str, Dict[str, float]]]:
    report: Dict[str, Dict[str, Dict[str, float]]] = {name: {} for name in BASELINES}
    if with_model:
        report["model"] = {}
    for repo, train, test in leave_repo_out(samples):
        for name, scorer in BASELINES.items():
            report[name][repo] = evaluate_scorer(test, scorer)
        if with_model and len({s.label for s in train}) == 2:
            from .model import RiskModel

            report["model"][repo] = evaluate_scores(test, RiskModel().fit(train).predict_proba(test))
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", help="JSONL: repo, commit_sha, timestamp, diff, label")
    parser.add_argument("--model", action="store_true", help="also train and score the learned model per held-out repo")
    args = parser.parse_args()
    print(json.dumps(run(load_jsonl(args.dataset), with_model=args.model), indent=2))


if __name__ == "__main__":
    main()
