"""Learned change-risk model: explainable linear + boosted trees, Platt-calibrated.

State is plain sklearn/numpy objects in a dict so it persists with skops (no pickle).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple

from .dataset import ChangeSample
from .diff import FileDiff
from .features import FEATURE_NAMES, added_text, extract_features

DECISIONS = ("low", "uncertain", "high")


def _deps():
    try:
        import numpy as np
        import scipy.sparse as sp
        from sklearn.ensemble import HistGradientBoostingClassifier
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression
        from sklearn.model_selection import StratifiedKFold
    except ImportError as e:
        raise ImportError("ML extras missing: pip install 'impact-scan[ml]'") from e
    return np, sp, HistGradientBoostingClassifier, TfidfVectorizer, LogisticRegression, StratifiedKFold


def _squash(np, x):
    return np.sign(x) * np.log1p(np.abs(x))


class RiskModel:
    """P(change introduces a vulnerability) with conformal abstention."""

    def __init__(self, seed: int = 0):
        self.seed = seed
        self.state: Optional[Dict[str, Any]] = None

    @classmethod
    def from_state(cls, state: Dict[str, Any]) -> "RiskModel":
        m = cls(seed=int(state["seed"]))
        m.state = state
        return m

    def _matrices(self, diffs: Sequence[Sequence[FileDiff]], tfidf, fit: bool):
        np, sp, *_ = _deps()
        extracted = [extract_features(d) for d in diffs]
        feats = np.array([[f[k] for k in FEATURE_NAMES] for f in extracted], dtype=float)
        feats = _squash(np, feats)
        texts = [added_text(d) for d in diffs]
        tf = tfidf.fit_transform(texts) if fit else tfidf.transform(texts)
        return feats, sp.hstack([sp.csr_matrix(feats), tf]).tocsr()

    @staticmethod
    def _fit_base(feats, X, y, seed):
        _, _, GBM, _, LR, _ = _deps()
        lin = LR(class_weight="balanced", C=1.0, max_iter=2000).fit(X, y)
        gbm = GBM(max_depth=3, max_iter=100, class_weight="balanced", random_state=seed).fit(feats, y)
        return lin, gbm

    @staticmethod
    def _logit(np, p):
        p = np.clip(p, 1e-6, 1 - 1e-6)
        return np.log(p / (1 - p))

    def fit(self, samples: Sequence[ChangeSample], platt: bool = True) -> "RiskModel":
        np, _, _, Tfidf, LR, SKF = _deps()
        y = np.array([s.label for s in samples])
        if len(set(y.tolist())) < 2:
            raise ValueError("training set needs both classes")
        diffs = [s.file_diffs for s in samples]
        tfidf = Tfidf(
            token_pattern=r"[A-Za-z_][A-Za-z0-9_]{2,}", max_features=5000, sublinear_tf=True,
            min_df=2 if len(samples) > 50 else 1,
        )
        feats, X = self._matrices(diffs, tfidf, fit=True)
        lin, gbm = self._fit_base(feats, X, y, self.seed)

        platt = None
        if platt and int(min(y.sum(), len(y) - y.sum())) >= 3:
            oof = np.zeros(len(y))
            for tr, te in SKF(n_splits=3, shuffle=True, random_state=self.seed).split(feats, y):
                l, g = self._fit_base(feats[tr], X[tr], y[tr], self.seed)
                oof[te] = (l.predict_proba(X[te])[:, 1] + g.predict_proba(feats[te])[:, 1]) / 2
            platt = LR().fit(self._logit(np, oof).reshape(-1, 1), y)
        self.state = {
            "seed": self.seed, "tfidf": tfidf, "lin": lin, "gbm": gbm, "platt": platt,
            "feature_names": list(FEATURE_NAMES), "conformal": None,
        }
        return self

    def predict_proba_diffs(self, diffs: Sequence[Sequence[FileDiff]]) -> List[float]:
        assert self.state, "call fit first"
        np, *_ = _deps()
        s = self.state
        feats, X = self._matrices(diffs, s["tfidf"], fit=False)
        p = (s["lin"].predict_proba(X)[:, 1] + s["gbm"].predict_proba(feats)[:, 1]) / 2
        if s["platt"] is not None:
            p = s["platt"].predict_proba(self._logit(np, p).reshape(-1, 1))[:, 1]
        return p.tolist()

    def predict_proba(self, samples: Sequence[ChangeSample]) -> List[float]:
        return self.predict_proba_diffs([s.file_diffs for s in samples])

    def explain_diffs(self, diffs: Sequence[FileDiff], top_n: int = 5) -> List[Tuple[str, float]]:
        """Largest positive contributions of the linear component, as (name, weight*value)."""
        assert self.state
        s = self.state
        _, X = self._matrices([diffs], s["tfidf"], fit=False)
        names = list(FEATURE_NAMES) + [f"tok:{t}" for t in s["tfidf"].get_feature_names_out()]
        row = X.tocoo()
        contrib = [(names[j], float(s["lin"].coef_[0][j] * v)) for j, v in zip(row.col, row.data)]
        return sorted((c for c in contrib if c[1] > 0), key=lambda c: -c[1])[:top_n]

    def explain(self, sample: ChangeSample, top_n: int = 5) -> List[Tuple[str, float]]:
        return self.explain_diffs(sample.file_diffs, top_n)

    def calibrate_conformal(self, calibration: Sequence[ChangeSample], alpha: float = 0.1) -> None:
        """Class-conditional split conformal on data the model never trained on."""
        from .conformal import class_conditional_thresholds

        probs = self.predict_proba(calibration)
        self.state["conformal"] = {
            "alpha": alpha,
            "thresholds": {
                str(k): v for k, v in class_conditional_thresholds([s.label for s in calibration], probs, alpha).items()
            },
        }

    def decide(self, probabilities: Sequence[float]) -> List[str]:
        from .conformal import decide

        conf = self.state["conformal"]
        if conf is None:
            raise RuntimeError("model is not conformally calibrated")
        thresholds = {int(k): v for k, v in conf["thresholds"].items()}
        return [decide(p, thresholds) for p in probabilities]
