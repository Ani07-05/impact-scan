"""Labeled change samples and leakage-aware splits."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterator, List, Sequence, Tuple, Union

from .diff import FileDiff, parse_unified_diff


@dataclass(frozen=True)
class ChangeSample:
    repo: str
    commit_sha: str
    timestamp: int
    diff: str
    label: int
    label_source: str = ""

    @property
    def file_diffs(self) -> List[FileDiff]:
        return parse_unified_diff(self.diff)


def load_jsonl(path: Union[str, Path]) -> List[ChangeSample]:
    samples = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                d = json.loads(line)
                samples.append(
                    ChangeSample(
                        d["repo"], d["commit_sha"], int(d["timestamp"]), d["diff"], int(d["label"]),
                        d.get("label_source", ""),
                    )
                )
    return samples


def dump_jsonl(samples: Sequence[ChangeSample], path: Union[str, Path]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        for s in samples:
            fh.write(
                json.dumps(
                    {"repo": s.repo, "commit_sha": s.commit_sha, "timestamp": s.timestamp,
                     "diff": s.diff, "label": s.label, "label_source": s.label_source}
                )
                + "\n"
            )


def leave_repo_out(
    samples: Sequence[ChangeSample],
) -> Iterator[Tuple[str, List[ChangeSample], List[ChangeSample]]]:
    """Yield (held_out_repo, train, test). Test repo never appears in train."""
    by_repo: Dict[str, List[ChangeSample]] = {}
    for s in samples:
        by_repo.setdefault(s.repo, []).append(s)
    for repo in sorted(by_repo):
        train = [s for r, group in by_repo.items() if r != repo for s in group]
        yield repo, train, by_repo[repo]


def temporal_split(
    samples: Sequence[ChangeSample], train_fraction: float = 0.7
) -> Tuple[List[ChangeSample], List[ChangeSample]]:
    ordered = sorted(samples, key=lambda s: s.timestamp)
    cut = int(len(ordered) * train_fraction)
    return ordered[:cut], ordered[cut:]
