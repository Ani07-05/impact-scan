import os
import subprocess
from pathlib import Path

import pytest

from impact_scan.ml.conformal import class_conditional_thresholds, coverage_report, decide
from impact_scan.ml.corpus import dedupe, label_repo
from impact_scan.ml.dataset import ChangeSample
from impact_scan.ml.osv import Advisory, parse_record

RECORD = {
    "id": "GHSA-xxxx",
    "published": "2024-01-01T00:00:00Z",
    "references": [
        {"url": "https://github.com/Owner/Repo/commit/ABCDEF1234567"},
        {"url": "https://github.com/Owner/Repo/issues/3"},
    ],
    "affected": [
        {"ranges": [{"type": "GIT", "repo": "https://github.com/owner/repo.git",
                     "events": [{"introduced": "1111111"}, {"fixed": "2222222"}]}]},
        {"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]},
    ],
}


def test_osv_extracts_fix_and_introduced_commits_per_repo():
    (adv,) = list(parse_record(RECORD, "PyPI"))
    assert adv.repo == "owner/repo"
    assert adv.fix_commits == ("2222222", "abcdef1234567")
    assert adv.introduced_commits == ("1111111",)


def test_osv_skips_malware_and_withdrawn():
    assert list(parse_record({**RECORD, "id": "MAL-1"}, "npm")) == []
    assert list(parse_record({**RECORD, "withdrawn": "2024"}, "npm")) == []


def test_conformal_per_class_coverage_on_calibration_set():
    labels = [1] * 20 + [0] * 80
    probs = [0.6 + 0.02 * i for i in range(20)] + [0.4 - 0.004 * i for i in range(80)]
    th = class_conditional_thresholds(labels, probs, 0.1)
    rep = coverage_report(labels, probs, th)
    assert rep["coverage_class1"] >= 0.9 and rep["coverage_class0"] >= 0.9
    assert decide(0.99, th) == "high" and decide(0.0, th) == "low"


def test_conformal_empty_class_is_conservative():
    th = class_conditional_thresholds([0, 0], [0.1, 0.2], 0.1)
    assert th[1] == 1.0


def test_dedupe_keeps_positive_label_for_identical_diffs():
    a = ChangeSample("r1", "a", 1, "same", 0)
    b = ChangeSample("r2", "b", 2, "same", 1)
    assert [s.label for s in dedupe([a, b])] == [1]


def _git(repo, *args):
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=env).stdout.strip()


def test_label_repo_uses_advisory_fix_commit_and_ignores_comment_only_blame(tmp_path):
    _git(tmp_path, "init", "-q")
    f = tmp_path / "app.py"
    f.write_text("# header\ndef a():\n    return 1\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "init")
    f.write_text("# header\ndef a():\n    return 1\n\ndef run(x):\n    eval(x)\n")
    _git(tmp_path, "commit", "-qam", "add runner")
    vuln = _git(tmp_path, "rev-parse", "HEAD")
    f.write_text("# header\ndef a():\n    return 1\n\ndef run(x):\n    return int(x)\n")
    _git(tmp_path, "commit", "-qam", "harden")
    fix = _git(tmp_path, "rev-parse", "HEAD")

    adv = Advisory("GHSA-1", "PyPI", "o/r", (fix[:10],), (), "")
    samples = {s.commit_sha: s for s in label_repo(tmp_path, "o/r", [adv])}
    assert fix not in samples
    assert samples[vuln].label == 1 and samples[vuln].label_source == "szz"
    assert all(s.label == 0 for sha, s in samples.items() if sha != vuln)


sklearn = pytest.importorskip("sklearn")
pytest.importorskip("skops")


def _synthetic():
    from .test_model_and_mine import synthetic

    return synthetic(("r1", "r2", "r3", "r4", "r5", "r6"), 10)


def test_train_and_evaluate_uses_disjoint_repos_and_reports_all_sections():
    from impact_scan.ml.training import train_and_evaluate

    model, card = train_and_evaluate(_synthetic())
    repos = card["repos"]
    assert not set(repos["train"]) & set(repos["test"])
    assert not set(repos["calibration"]) & set(repos["test"])
    assert not set(repos["train"]) & set(repos["calibration"])
    assert {"model", "churn", "keyword"} <= set(card["metrics_unseen_repos"])
    assert "abstain_rate" in card["conformal"]
    assert set(card["robustness"]) == {"rename_locals", "reformat_whitespace", "inject_dead_code", "inject_comments"}


def test_artifact_roundtrip_and_tamper_detection(tmp_path):
    from impact_scan.ml import artifact
    from impact_scan.ml.training import train_and_evaluate

    model, card = train_and_evaluate(_synthetic())
    artifact.save(model, tmp_path, card)
    loaded, _ = artifact.load(tmp_path)
    samples = _synthetic()[:6]
    assert loaded.predict_proba(samples) == model.predict_proba(samples)
    assert loaded.decide(loaded.predict_proba(samples)) == model.decide(model.predict_proba(samples))

    (tmp_path / artifact.MODEL_FILE).write_bytes(b"tampered")
    with pytest.raises(artifact.UntrustedModelError):
        artifact.load(tmp_path)


def test_score_changes_ranks_and_explains_hunks():
    from impact_scan.ml.diff import parse_unified_diff
    from impact_scan.ml.service import Change, score_changes
    from impact_scan.ml.training import train_and_evaluate
    from .test_ml_core import calm_diff, risky_diff

    model, _ = train_and_evaluate(_synthetic())
    changes = [Change("a" * 40, "docs", "x", tuple(parse_unified_diff(calm_diff(1)))),
               Change("b" * 40, "runner", "x", tuple(parse_unified_diff(risky_diff(1))))]
    results = score_changes(model, changes)
    assert results[0].sha.startswith("b") and results[0].category == "command-injection"
    from impact_scan.ml.render import to_markdown

    assert "Impact Scan" in to_markdown(results)
