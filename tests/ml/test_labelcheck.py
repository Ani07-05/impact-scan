import csv

import pytest

from impact_scan.ml.dataset import ChangeSample
from impact_scan.ml.labelcheck import sample_positives, score_sheet, wilson


def test_sample_caps_per_repo_and_only_positives():
    s = [ChangeSample("big", str(i), i, "", 1) for i in range(50)] + [ChangeSample("small", "x", 1, "", 1)]
    s += [ChangeSample("big", f"n{i}", i, "", 0) for i in range(20)]
    picks = sample_positives(s, 100, per_repo_cap=4)
    assert len(picks) == 5 and all(p.label for p in picks)


def test_wilson_interval_contains_estimate():
    lo, hi = wilson(70, 100)
    assert lo < 0.7 < hi and 0.6 < lo and hi < 0.8


def test_score_sheet_excludes_unsure_and_splits_by_source(tmp_path):
    path = tmp_path / "s.csv"
    rows = [("szz", "Y"), ("szz", "N"), ("szz", "U"), ("osv", "Y"), ("osv", ""), ("szz", "y")]
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["id", "label_source", "verdict"])
        w.writeheader()
        for i, (src, v) in enumerate(rows):
            w.writerow({"id": i, "label_source": src, "verdict": v})
    r = score_sheet(path)
    assert r["pending"] == 1
    assert r["overall"]["yes"] == 3 and r["overall"]["no"] == 1 and r["overall"]["unsure"] == 1
    assert r["by_source"]["szz"]["precision"] == pytest.approx(2 / 3)


def test_score_sheet_rejects_unknown_verdict(tmp_path):
    path = tmp_path / "s.csv"
    path.write_text("id,label_source,verdict\n1,szz,maybe\n")
    with pytest.raises(ValueError):
        score_sheet(path)
