"""Manual audit of SZZ label precision: sample positives, show evidence, score the verdicts."""

from __future__ import annotations

import csv
import math
import random
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Sequence, Set, Tuple

from .corpus import _resolve
from .dataset import ChangeSample
from .mine import _git, introducing_commits
from .osv import Advisory

VERDICTS = ("Y", "N", "U")
MAX_DIFF_CHARS = 3500
COLUMNS = ["id", "repo", "label_source", "advisory", "introducing_commit", "fix_commit", "verdict", "notes"]


def sample_positives(samples: Sequence[ChangeSample], n: int, per_repo_cap: int = 4, seed: int = 0) -> List[ChangeSample]:
    """Random positives spread over repos so one large repo cannot dominate the audit."""
    by_repo: Dict[str, List[ChangeSample]] = defaultdict(list)
    for s in samples:
        if s.label:
            by_repo[s.repo].append(s)
    rng = random.Random(seed)
    picked: List[ChangeSample] = []
    for group in by_repo.values():
        rng.shuffle(group)
        picked += group[:per_repo_cap]
    rng.shuffle(picked)
    return picked[:n]


def find_provenance(
    repo_path: Path, sample: ChangeSample, advisories: Sequence[Advisory], cache: Dict[Tuple[Path, str], Set[str]]
) -> Tuple[str, str]:
    """(advisory id, fix commit) that produced this positive, or ('', '') when unrecoverable."""
    for adv in advisories:
        if sample.commit_sha in {_resolve(repo_path, c) for c in adv.introduced_commits}:
            return adv.id, ""
        for fix in adv.fix_commits:
            full = _resolve(repo_path, fix)
            if not full:
                continue
            if (repo_path, full) not in cache:
                cache[(repo_path, full)] = introducing_commits(repo_path, full)
            if sample.commit_sha in cache[(repo_path, full)]:
                return adv.id, full
    return "", ""


def _clip(text: str) -> str:
    return text if len(text) <= MAX_DIFF_CHARS else text[:MAX_DIFF_CHARS] + "\n... [truncated]"


def build_sheet(
    picks: Sequence[ChangeSample], repos_dir: Path, advisories: Sequence[Advisory], out_dir: Path
) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    by_repo: Dict[str, List[Advisory]] = defaultdict(list)
    for a in advisories:
        by_repo[a.repo].append(a)
    rows, cases = [], []
    szz_cache: Dict[Tuple[Path, str], Set[str]] = {}
    for i, s in enumerate(picks, start=1):
        path = repos_dir / s.repo.replace("/", "__")
        adv_id, fix = find_provenance(path, s, by_repo[s.repo], szz_cache)
        rows.append({
            "id": i, "repo": s.repo, "label_source": s.label_source, "advisory": adv_id,
            "introducing_commit": f"https://github.com/{s.repo}/commit/{s.commit_sha}",
            "fix_commit": f"https://github.com/{s.repo}/commit/{fix}" if fix else "",
            "verdict": "", "notes": "",
        })
        msg = _git(path, "show", "-s", "--format=%an, %ad%n%s%n%n%b", "--date=short", s.commit_sha).strip()
        fix_diff = _clip(_git(path, "show", "--format=%s", "--no-color", fix)) if fix else "(fix commit not recovered)"
        cases.append(
            f"## {i}. {s.repo} {adv_id}\n\nlabel_source: `{s.label_source}`\n\n"
            f"### Commit blamed as introducing the bug\n```\n{msg}\n```\n```diff\n{_clip(s.diff)}\n```\n\n"
            f"### Advisory fix\n```diff\n{fix_diff}\n```\n"
        )
    with open(out_dir / "sheet.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows)
    (out_dir / "cases.md").write_text(
        "# Label audit\n\nFor each case: does the blamed commit add code that is part of the vulnerability "
        "the fix removes?\n\n- **Y**: yes, the blamed change contributes to the vulnerability\n"
        "- **N**: no (refactor, rename, comment, unrelated edit, or the fix is not a security fix)\n"
        "- **U**: cannot tell\n\nWrite verdicts in `sheet.csv`.\n\n---\n\n" + "\n---\n\n".join(cases),
        encoding="utf-8",
    )
    return len(rows)


def wilson(k: int, n: int, z: float = 1.96) -> Tuple[float, float]:
    if n == 0:
        return 0.0, 1.0
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (c - m) / d, (c + m) / d


def score_sheet(csv_path: Path) -> Dict[str, object]:
    """Precision = Y / (Y + N). Unsure verdicts are excluded and reported, not counted as wins."""
    with open(csv_path, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    verdicts = [r["verdict"].strip().upper() for r in rows]
    bad = sorted({v for v in verdicts if v and v not in VERDICTS})
    if bad:
        raise ValueError(f"unknown verdicts {bad}; use Y, N or U")
    pending = sum(1 for v in verdicts if not v)

    def stats(subset: Sequence[str]) -> Dict[str, object]:
        y, n = subset.count("Y"), subset.count("N")
        lo, hi = wilson(y, y + n)
        return {"yes": y, "no": n, "unsure": subset.count("U"),
                "precision": y / (y + n) if y + n else float("nan"), "ci95": (lo, hi)}

    by_source: Dict[str, List[str]] = defaultdict(list)
    for r, v in zip(rows, verdicts):
        if v:
            by_source[r["label_source"]].append(v)
    return {"pending": pending, "overall": stats([v for v in verdicts if v]),
            "by_source": {k: stats(v) for k, v in by_source.items()}}
