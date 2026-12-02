import random

from impact_scan.ml.dataset import ChangeSample
from impact_scan.ml.evaluate import RepoResult, age_score, cluster_bootstrap, drop_censored, time_matched
from impact_scan.ml.metrics import average_precision


def _skewed():
    """Positives are old; negatives span all time. Age alone separates them."""
    rng = random.Random(1)
    out = []
    for repo in ("a", "b"):
        out += [ChangeSample(repo, f"p{i}", 100 + i, "", 1) for i in range(20)]
        out += [ChangeSample(repo, f"n{i}", rng.randint(0, 5000), "", 0) for i in range(300)]
    return out


def test_age_predicts_label_on_skewed_sampling_but_not_after_matching():
    raw = _skewed()
    raw_ap = average_precision([s.label for s in raw], age_score(raw))
    matched = time_matched(raw, ratio=5, max_gap=300)
    m_ap = average_precision([s.label for s in matched], age_score(matched))
    base = sum(s.label for s in matched) / len(matched)
    assert raw_ap > 0.5
    assert m_ap < raw_ap / 2 and m_ap < base + 0.15


def test_time_matched_ratio_and_no_reuse():
    matched = time_matched(_skewed(), ratio=5, max_gap=10**9)
    for repo in ("a", "b"):
        g = [s for s in matched if s.repo == repo]
        assert sum(s.label for s in g) == 20
        assert sum(1 - s.label for s in g) == 100
        assert len({s.commit_sha for s in g}) == len(g)


def test_drop_censored_removes_commits_after_last_positive():
    s = [ChangeSample("r", "p", 10, "", 1), ChangeSample("r", "o", 5, "", 0), ChangeSample("r", "n", 99, "", 0)]
    assert {x.commit_sha for x in drop_censored(s)} == {"p", "o"}


def test_cluster_bootstrap_ci_brackets_mean_and_detects_gap():
    res = [RepoResult(f"r{i}", 100, 10, {"model": 0.5 + 0.01 * (i % 3), "b": 0.3}, {"model": 0.5, "b": 0.3}) for i in range(20)]
    mean, lo, hi = cluster_bootstrap(res, "pr_auc", "model")
    assert lo <= mean <= hi
    diff, dlo, _ = cluster_bootstrap(res, "pr_auc", "model", "b")
    assert dlo > 0.15


def test_caliper_drops_positives_without_close_negatives():
    s = [ChangeSample("r", "p", 0, "", 1)] + [ChangeSample("r", f"n{i}", 10_000 + i, "", 0) for i in range(10)]
    assert time_matched(s, ratio=5, max_gap=100) == []
