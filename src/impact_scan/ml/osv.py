"""Extract fix and introducing commits from OSV advisories (https://ossf.github.io/osv-schema/)."""

from __future__ import annotations

import json
import re
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterator, List, Tuple

OSV_BASE = "https://osv-vulnerabilities.storage.googleapis.com"
_COMMIT_URL = re.compile(r"^https://github\.com/([\w.-]+/[\w.-]+)/commit/([0-9a-f]{7,40})", re.I)
_REPO_URL = re.compile(r"^https?://github\.com/([\w.-]+/[\w.-]+?)(?:\.git)?/?$", re.I)


@dataclass(frozen=True)
class Advisory:
    id: str
    ecosystem: str
    repo: str
    fix_commits: Tuple[str, ...]
    introduced_commits: Tuple[str, ...]
    published: str


def download_ecosystem(ecosystem: str, dest: Path) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.exists():
        with urllib.request.urlopen(f"{OSV_BASE}/{ecosystem}/all.zip", timeout=120) as r, open(dest, "wb") as out:
            out.write(r.read())
    return dest


def parse_record(record: Dict, ecosystem: str) -> Iterator[Advisory]:
    """Yield one Advisory per GitHub repo the record references. Malware records are skipped."""
    if record.get("id", "").startswith("MAL-") or record.get("withdrawn"):
        return
    fixes: Dict[str, set] = {}
    for ref in record.get("references", []):
        m = _COMMIT_URL.match(ref.get("url", ""))
        if m:
            fixes.setdefault(m.group(1).lower(), set()).add(m.group(2).lower())
    introduced: Dict[str, set] = {}
    for affected in record.get("affected", []):
        for rng in affected.get("ranges", []):
            if rng.get("type") != "GIT":
                continue
            m = _REPO_URL.match(rng.get("repo", ""))
            if not m:
                continue
            repo = m.group(1).lower()
            for event in rng.get("events", []):
                sha = event.get("introduced")
                if sha and sha != "0":
                    introduced.setdefault(repo, set()).add(sha.lower())
                if event.get("fixed"):
                    fixes.setdefault(repo, set()).add(event["fixed"].lower())
    for repo, shas in fixes.items():
        yield Advisory(
            id=record["id"],
            ecosystem=ecosystem,
            repo=repo,
            fix_commits=tuple(sorted(shas)),
            introduced_commits=tuple(sorted(introduced.get(repo, ()))),
            published=record.get("published", ""),
        )


def load_advisories(zip_path: Path, ecosystem: str) -> List[Advisory]:
    out: List[Advisory] = []
    with zipfile.ZipFile(zip_path) as z:
        for name in z.namelist():
            out.extend(parse_record(json.loads(z.read(name)), ecosystem))
    return out
