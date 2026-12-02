"""Mine labeled change samples from a local git repo with SZZ-style blame.

Label 1: commit that introduced lines later removed by a security-fix commit.
Label 0: every other mined commit. This is weak labeling: unlabeled does not
mean safe (latent bugs not yet fixed), so treat metrics as relative, not absolute.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path
from typing import Dict, List, Set

from .dataset import ChangeSample

FIX_MESSAGE = re.compile(
    r"CVE-\d{4}-\d+|\b(security|vulnerab\w*|xss|csrf|ssrf|sql ?injection|rce|overflow|sanitiz\w*|escap\w*|traversal)\b",
    re.I,
)
CODE_EXT = (".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".java", ".rb", ".php", ".c", ".cc", ".cpp", ".h", ".rs")
MAX_DIFF_BYTES = 200_000
_OLD_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+")


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, errors="replace", check=True
    ).stdout


_TRIVIAL_LINE = re.compile(r"^\s*(#|//|\*|/\*|\*/)?\s*$|^\s*(#|//|/\*|\*)")
MAX_FIX_FILES = 10
MAX_FIX_REMOVED_LINES = 400
MAX_INTRODUCERS = 20


def _removed_ranges(zero_context_diff: str) -> Dict[str, List[range]]:
    """Old-side line ranges removed per file, ignoring comment-only and blank hunks.

    Blaming comment or whitespace edits attributes the bug to unrelated commits (BIC-Hunter noise).
    """
    ranges: Dict[str, List[range]] = {}
    path = None
    current = None
    nontrivial = False

    def flush():
        if path and current is not None and nontrivial:
            ranges.setdefault(path, []).append(current)

    for line in zero_context_diff.splitlines():
        if line.startswith("--- "):
            flush()
            current, nontrivial = None, False
            path = line[4:].removeprefix("a/") if line != "--- /dev/null" else None
        elif path and (m := _OLD_HUNK.match(line)):
            flush()
            start, length = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
            current, nontrivial = (range(start, start + length) if length else None), False
        elif current is not None and line.startswith("-") and not line.startswith("---"):
            nontrivial = nontrivial or not _TRIVIAL_LINE.match(line[1:])
    flush()
    return ranges


def introducing_commits(repo: Path, fix_sha: str) -> Set[str]:
    """SZZ-style: commits that last touched lines the fix removed. Empty if the fix looks like a refactor."""
    diff = _git(repo, "diff", "-U0", "--no-color", f"{fix_sha}^", fix_sha)
    ranges = {p: rs for p, rs in _removed_ranges(diff).items() if p.endswith(CODE_EXT)}
    removed = sum(len(r) for rs in ranges.values() for r in rs)
    if not ranges or len(ranges) > MAX_FIX_FILES or removed > MAX_FIX_REMOVED_LINES:
        return set()
    out: Set[str] = set()
    for path, rs in ranges.items():
        for r in rs:
            try:
                blame = _git(repo, "blame", "-w", "-M", "--porcelain", "-L", f"{r.start},{r.stop - 1}",
                             f"{fix_sha}^", "--", path)
            except subprocess.CalledProcessError:
                continue
            out.update(re.findall(r"^([0-9a-f]{40}) \d+ \d+", blame, re.M))
    return out if len(out) <= MAX_INTRODUCERS else set()


def mine_repo(repo: Path, name: str, max_commits: int = 2000, max_fixes: int = 300) -> List[ChangeSample]:
    log = _git(repo, "log", "--no-merges", f"-n{max_commits}", "--format=%H%x00%ct%x00%s")
    commits = [line.split("\0", 2) for line in log.splitlines() if line.count("\0") == 2]
    known = {sha for sha, _, _ in commits}

    vulnerable: Set[str] = set()
    fixes = [sha for sha, _, subject in commits if FIX_MESSAGE.search(subject)][:max_fixes]
    for sha in fixes:
        try:
            vulnerable |= introducing_commits(repo, sha)
        except subprocess.CalledProcessError:
            continue

    samples = []
    for sha, ts, subject in commits:
        if FIX_MESSAGE.search(subject):
            continue
        diff = _git(repo, "show", "--format=", "--no-color", sha)
        if not diff or len(diff) > MAX_DIFF_BYTES:
            continue
        samples.append(ChangeSample(name, sha, int(ts), diff, int(sha in vulnerable and sha in known)))
    return samples


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("-o", "--out", type=Path, required=True)
    parser.add_argument("--name")
    parser.add_argument("--max-commits", type=int, default=2000)
    args = parser.parse_args()
    samples = mine_repo(args.repo, args.name or args.repo.resolve().name, args.max_commits)
    with open(args.out, "a", encoding="utf-8") as fh:
        for s in samples:
            fh.write(json.dumps({"repo": s.repo, "commit_sha": s.commit_sha, "timestamp": s.timestamp,
                                 "diff": s.diff, "label": s.label}) + "\n")
    print(f"{len(samples)} samples, {sum(s.label for s in samples)} positive -> {args.out}")


if __name__ == "__main__":
    main()
