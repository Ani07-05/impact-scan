import subprocess
from pathlib import Path

import pytest

from impact_scan.ml.bench import run
from impact_scan.ml.dataset import ChangeSample
from impact_scan.ml.mine import mine_repo

from .test_ml_core import calm_diff, risky_diff

pytest.importorskip("sklearn")


def synthetic(repos=("r1", "r2", "r3"), n=8):
    out = []
    for repo in repos:
        for i in range(n):
            out.append(ChangeSample(repo, f"v{i}", i, risky_diff(i), 1))
            out.append(ChangeSample(repo, f"c{i}", i, calm_diff(i), 0))
    return out


def test_model_ranks_unseen_repo_and_explains():
    from impact_scan.ml.model import RiskModel

    samples = synthetic()
    train = [s for s in samples if s.repo != "r3"]
    test = [s for s in samples if s.repo == "r3"]
    model = RiskModel().fit(train)
    probs = model.predict_proba(test)
    assert all(0 <= p <= 1 for p in probs)
    assert min(p for p, s in zip(probs, test) if s.label) > max(p for p, s in zip(probs, test) if not s.label)
    names = [n for n, _ in model.explain(next(s for s in test if s.label))]
    assert any("exec" in n or "eval" in n or "sensitive" in n for n in names)


def test_bench_includes_model_per_held_out_repo():
    report = run(synthetic(), with_model=True)
    assert set(report["model"]) == {"r1", "r2", "r3"}
    assert report["model"]["r1"]["pr_auc"] == 1.0


def test_single_class_training_rejected():
    from impact_scan.ml.model import RiskModel

    with pytest.raises(ValueError):
        RiskModel().fit([s for s in synthetic() if s.label == 0])


def _git(repo: Path, *args: str, env_extra=None):
    import os

    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=env)


def test_mine_labels_introducing_commit_of_security_fix(tmp_path):
    _git(tmp_path, "init", "-q")
    f = tmp_path / "app.py"
    f.write_text("def a():\n    return 1\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "init")
    f.write_text("def a():\n    return 1\n\ndef run(x):\n    eval(x)\n")
    _git(tmp_path, "commit", "-qam", "add runner")
    (tmp_path / "README.md").write_text("hi\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "docs")
    f.write_text("def a():\n    return 1\n\ndef run(x):\n    return int(x)\n")
    _git(tmp_path, "commit", "-qam", "fix: security issue eval injection CVE-2024-0001")

    samples = {s.commit_sha: s for s in mine_repo(tmp_path, "tmp")}
    labels = {_subject(tmp_path, sha): s.label for sha, s in samples.items()}
    assert labels == {"init": 0, "add runner": 1, "docs": 0}


def _subject(repo, sha):
    return subprocess.run(["git", "-C", str(repo), "log", "-1", "--format=%s", sha], capture_output=True, text=True).stdout.strip()
