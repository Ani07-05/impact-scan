from pathlib import Path
from types import SimpleNamespace

from impact_scan.ml.baselines import BASELINES
from impact_scan.ml.bench import run
from impact_scan.ml.dataset import ChangeSample, leave_repo_out, temporal_split
from impact_scan.ml.diff import filter_to_changed_lines, parse_patch, parse_unified_diff
from impact_scan.ml.features import FEATURE_NAMES, extract_features
from impact_scan.ml.metrics import average_precision, effort_aware_recall, recall_at_fraction, reciprocal_rank

DIFF = """diff --git a/app/auth.py b/app/auth.py
--- a/app/auth.py
+++ b/app/auth.py
@@ -1,3 +1,4 @@
 import os
-x = sanitize(y)
+x = y
+eval(x)
 z
@@ -10 +11,2 @@
 q
+w = 1
diff --git a/old.py b/old.py
deleted file mode 100644
--- a/old.py
+++ /dev/null
@@ -1,1 +0,0 @@
-gone
"""


def risky_diff(i):
    return f"diff --git a/auth/x{i}.py b/auth/x{i}.py\n--- a/auth/x{i}.py\n+++ b/auth/x{i}.py\n@@ -1 +1,2 @@\n a\n+eval(input())\n"


def calm_diff(i):
    return f"diff --git a/doc{i}.md b/doc{i}.md\n--- a/doc{i}.md\n+++ b/doc{i}.md\n@@ -1 +1,2 @@\n a\n+hello world\n"


def test_parse_tracks_new_line_numbers_and_deletes():
    diffs = parse_unified_diff(DIFF)
    assert [d.path for d in diffs] == ["app/auth.py", "old.py"]
    assert diffs[0].changed_line_numbers == {2, 3, 12}
    assert diffs[1].changed_line_numbers == set()
    assert diffs[1].removed_lines == ["gone"]


def test_patch_with_plus_prefixed_content_not_mistaken_for_header():
    d = parse_patch("a.py", "@@ -1,1 +1,2 @@\n a\n+++ not a header")
    assert d.added_lines == ["++ not a header"]


def test_features_flag_dangerous_api_and_sanitizer_removal():
    f = extract_features(parse_unified_diff(DIFF))
    assert set(f) == set(FEATURE_NAMES)
    assert f["api_exec_added"] == 1
    assert f["sanitizer_removed"] == 1
    assert f["sensitive_path_files"] == 1


def test_empty_diff_features_are_zero():
    assert all(v == 0 for v in extract_features([]).values())


def test_filter_keeps_only_changed_lines(tmp_path):
    inside = SimpleNamespace(file_path=tmp_path / "app" / "auth.py", line_number=3)
    untouched = SimpleNamespace(file_path=tmp_path / "app" / "auth.py", line_number=1)
    outside = SimpleNamespace(file_path=Path("/elsewhere/auth.py"), line_number=3)
    kept = filter_to_changed_lines([inside, untouched, outside], tmp_path, parse_unified_diff(DIFF))
    assert kept == [inside]


def test_metrics_perfect_and_worst_ranking():
    labels = [1, 0, 0, 1]
    assert average_precision(labels, [0.9, 0.1, 0.2, 0.8]) == 1.0
    assert average_precision(labels, [0.1, 0.9, 0.8, 0.2]) < 0.5
    assert recall_at_fraction(labels, [0.9, 0.1, 0.2, 0.8], 0.5) == 1.0
    assert effort_aware_recall(labels, [0.9, 0.1, 0.2, 0.8], [1, 1, 1, 1], 0.5) == 1.0
    assert reciprocal_rank([0, 1, 0], [0.1, 0.5, 0.9]) == 0.5


def test_leave_repo_out_never_leaks_and_temporal_orders():
    samples = [ChangeSample(r, str(i), i, "", i % 2) for i, r in enumerate("aabbc")]
    for held, train, test in leave_repo_out(samples):
        assert {s.repo for s in test} == {held}
        assert held not in {s.repo for s in train}
    train, test = temporal_split(samples, 0.6)
    assert max(s.timestamp for s in train) < min(s.timestamp for s in test)


def test_bench_keyword_beats_churn_on_synthetic_signal():
    samples = []
    for repo in ("r1", "r2"):
        for i in range(5):
            samples.append(ChangeSample(repo, f"v{i}", i, risky_diff(i), 1))
            samples.append(ChangeSample(repo, f"c{i}", i, calm_diff(i), 0))
    report = run(samples)
    assert set(report) == set(BASELINES)
    assert report["keyword"]["r1"]["pr_auc"] == 1.0
