"""Build a labeled change corpus from OSV advisories.

Positive: commit named as `introduced` by an OSV GIT range, or blamed (SZZ) from a fix commit.
Negative: any other non-merge commit in the same repo, excluding fix commits.
Negatives are weak: a latent, not-yet-reported bug is labeled 0.
"""

from __future__ import annotations

import hashlib
import logging
import os
import random
import shutil
import subprocess
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .dataset import ChangeSample
from .mine import CODE_EXT, MAX_DIFF_BYTES, _git, introducing_commits
from .osv import Advisory

log = logging.getLogger(__name__)


def clone_bare(repo: str, cache: Path, timeout: int = 150) -> Optional[Path]:
    """Clone into a temp dir and rename on success, so an interrupted clone is never mistaken for a complete one."""
    dest = cache / repo.replace("/", "__")
    if dest.exists():
        return dest
    cache.mkdir(parents=True, exist_ok=True)
    tmp = cache / (dest.name + ".partial")
    shutil.rmtree(tmp, ignore_errors=True)
    try:
        subprocess.run(
            ["git", "clone", "--bare", "--quiet", f"https://github.com/{repo}.git", str(tmp)],
            check=True, capture_output=True, timeout=timeout,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
        log.warning("clone failed for %s: %s", repo, type(e).__name__)
        shutil.rmtree(tmp, ignore_errors=True)
        return None
    tmp.rename(dest)
    return dest


def _resolve(repo: Path, sha: str) -> Optional[str]:
    try:
        return _git(repo, "rev-parse", "--verify", "--quiet", f"{sha}^{{commit}}").strip() or None
    except subprocess.CalledProcessError:
        return None


def label_repo(
    repo_path: Path, name: str, advisories: Sequence[Advisory], negatives_per_positive: int = 12
) -> List[ChangeSample]:
    fix_shas: Set[str] = set()
    positives: Dict[str, str] = {}
    for adv in advisories:
        for sha in adv.fix_commits:
            full = _resolve(repo_path, sha)
            if not full:
                continue
            fix_shas.add(full)
            for intro in introducing_commits(repo_path, full):
                positives.setdefault(intro, "szz")
        for sha in adv.introduced_commits:
            full = _resolve(repo_path, sha)
            if full:
                positives[full] = "osv"

    positive_times = {}
    for sha in positives:
        try:
            positive_times[sha] = int(_git(repo_path, "show", "-s", "--format=%ct", sha).strip())
        except subprocess.CalledProcessError:
            continue
    positives = {sha: src for sha, src in positives.items() if sha in positive_times}

    samples: List[ChangeSample] = []

    def add(sha: str, ts: int, label: int) -> None:
        diff = _git(repo_path, "show", "--format=", "--no-color", sha)
        if diff and len(diff) <= MAX_DIFF_BYTES and any(ext in diff for ext in CODE_EXT):
            samples.append(ChangeSample(name, sha, ts, diff, label, positives.get(sha, "")))

    for sha, ts in positive_times.items():
        add(sha, ts, 1)
    if not positive_times:
        return samples

    # Negatives must span the positives' whole time range. Sampling only recent history makes
    # commit age predict the label, since SZZ positives are old commits whose lines survived until a fix.
    since = min(positive_times.values())
    log_out = _git(repo_path, "log", "--no-merges", f"--since={since}", "--format=%H%x00%ct")
    pool = [(sha, int(ts)) for sha, ts in (l.split("\0") for l in log_out.splitlines() if "\0" in l)
            if sha not in fix_shas and sha not in positives]
    random.Random(0).shuffle(pool)
    for sha, ts in pool[: negatives_per_positive * len(positive_times)]:
        add(sha, ts, 0)
    return samples


def dedupe(samples: Iterable[ChangeSample]) -> List[ChangeSample]:
    """Drop identical diffs (forks, cherry-picks, backports) so they cannot straddle a split."""
    seen: Dict[str, ChangeSample] = {}
    for s in samples:
        key = hashlib.sha256(s.diff.encode()).hexdigest()
        if key not in seen or (s.label and not seen[key].label):
            seen[key] = s
    return list(seen.values())


def build_corpus(
    advisories: Sequence[Advisory],
    cache: Path,
    max_repos: int,
    workers: int = 4,
    min_advisories: int = 2,
    max_advisories: int = 60,
) -> Tuple[List[ChangeSample], Dict[str, str]]:
    by_repo: Dict[str, List[Advisory]] = defaultdict(list)
    for a in advisories:
        by_repo[a.repo].append(a)
    eligible = [r for r in by_repo if min_advisories <= len(by_repo[r]) <= max_advisories]
    ranked = sorted(eligible, key=lambda r: -len(by_repo[r]))[:max_repos]

    def work(repo: str):
        path = clone_bare(repo, cache)
        if path is None:
            return repo, None
        try:
            return repo, label_repo(path, repo, by_repo[repo])
        except Exception as e:
            log.warning("labeling failed for %s: %s", repo, e)
            return repo, None

    samples: List[ChangeSample] = []
    status: Dict[str, str] = {}
    with ThreadPoolExecutor(workers) as pool:
        for repo, result in pool.map(work, ranked):
            status[repo] = "failed" if result is None else f"{len(result)} samples, {sum(s.label for s in result)} positive"
            samples.extend(result or [])
    return dedupe(samples), status
