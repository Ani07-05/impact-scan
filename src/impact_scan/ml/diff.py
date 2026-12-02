"""Unified diff parsing. Pure: text in, immutable structures out."""

from __future__ import annotations

import re
from pathlib import Path
from dataclasses import dataclass
from typing import Dict, List, Set, Tuple

_HUNK_HEADER = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@dataclass(frozen=True)
class Hunk:
    new_start: int
    added: Tuple[Tuple[int, str], ...]
    removed: Tuple[str, ...]


@dataclass(frozen=True)
class FileDiff:
    path: str
    hunks: Tuple[Hunk, ...]

    @property
    def added_lines(self) -> List[str]:
        return [text for h in self.hunks for _, text in h.added]

    @property
    def removed_lines(self) -> List[str]:
        return [text for h in self.hunks for text in h.removed]

    @property
    def changed_line_numbers(self) -> Set[int]:
        return {no for h in self.hunks for no, _ in h.added}


def parse_patch(path: str, patch: str) -> FileDiff:
    """Parse the per-file patch body returned by the GitHub PR files API."""
    hunks: List[Hunk] = []
    lines = patch.splitlines()
    i = 0
    while i < len(lines):
        m = _HUNK_HEADER.match(lines[i])
        i += 1
        if not m:
            continue
        old_left = int(m.group(2) if m.group(2) is not None else 1)
        new_left = int(m.group(4) if m.group(4) is not None else 1)
        new_no = int(m.group(3))
        new_start = new_no
        added: List[Tuple[int, str]] = []
        removed: List[str] = []
        while i < len(lines) and (old_left > 0 or new_left > 0):
            line = lines[i]
            i += 1
            if line.startswith("\\"):
                continue
            tag, text = line[:1], line[1:]
            if tag == "+":
                added.append((new_no, text))
                new_no += 1
                new_left -= 1
            elif tag == "-":
                removed.append(text)
                old_left -= 1
            else:
                new_no += 1
                new_left -= 1
                old_left -= 1
        hunks.append(Hunk(new_start, tuple(added), tuple(removed)))
    return FileDiff(path, tuple(hunks))


def parse_unified_diff(text: str) -> List[FileDiff]:
    """Parse `git diff` / `git show` output into one FileDiff per file."""
    chunks: List[Tuple[str, List[str]]] = []
    old_path = ""
    for line in text.splitlines():
        if line.startswith("diff --git "):
            chunks.append(("", []))
            old_path = ""
        elif not chunks:
            continue
        elif line.startswith("--- ") and not chunks[-1][1]:
            old_path = line[4:].removeprefix("a/")
        elif line.startswith("+++ ") and not chunks[-1][1]:
            new_path = line[4:].removeprefix("b/")
            chunks[-1] = (old_path if new_path == "/dev/null" else new_path, chunks[-1][1])
        elif chunks[-1][0] or line.startswith("@@") or chunks[-1][1]:
            chunks[-1][1].append(line)
    return [parse_patch(path, "\n".join(body)) for path, body in chunks if path]


def changed_lines_by_path(diffs: List[FileDiff]) -> Dict[str, Set[int]]:
    return {d.path: d.changed_line_numbers for d in diffs}


def filter_to_changed_lines(findings, repo_root, diffs: List[FileDiff]):
    """Keep findings sitting on lines the diff added or modified.

    Findings carry resolved absolute paths; diff paths are repo-relative.
    """
    root = Path(repo_root).resolve()
    changed = changed_lines_by_path(diffs)
    kept = []
    for f in findings:
        try:
            rel = Path(f.file_path).resolve().relative_to(root).as_posix()
        except ValueError:
            continue
        if f.line_number in changed.get(rel, ()):
            kept.append(f)
    return kept
