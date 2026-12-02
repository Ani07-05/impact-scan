"""Change-level feature extraction. Pure: FileDiffs in, flat numeric dict out."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Dict, List, Sequence

from .diff import FileDiff

SENSITIVE_PATH_TERMS = (
    "auth", "login", "session", "token", "crypto", "password", "secret",
    "permission", "acl", "admin", "oauth", "jwt", "middleware", "sanitiz",
    "upload", "payment", "cors", "csrf",
)

DANGEROUS_API: Dict[str, "re.Pattern[str]"] = {
    "exec": re.compile(r"\b(eval|exec|os\.system|os\.popen|subprocess\.\w+|child_process|new Function)\b|shell\s*=\s*True"),
    "deserialize": re.compile(r"\b(pickle\.loads?|yaml\.load|marshal\.loads?|unserialize|ObjectInputStream)\b"),
    "sql": re.compile(r"\.(execute|executemany|raw|query)\s*\(.*(f[\"']|%s|\+|\.format\()", re.I),
    "crypto": re.compile(r"\b(md5|sha1|DES|RC4|ECB)\b|Math\.random|random\.random", re.I),
    "net": re.compile(r"\b(urlopen|requests\.(get|post)|fetch|axios)\b|verify\s*=\s*False"),
    "fs": re.compile(r"\b(send_file|send_from_directory|os\.path\.join|readFile|createReadStream)\b"),
    "xss": re.compile(r"innerHTML|dangerouslySetInnerHTML|render_template_string|\|\s*safe\b|mark_safe"),
    "secret": re.compile(r"(password|passwd|secret|api_?key|token)\s*[:=]\s*[\"'][^\"']{4,}", re.I),
}

SANITIZER = re.compile(r"\b(escape|sanitize|sanitise|validate|parameteri[sz]e|csrf|check_password|bleach|html\.escape)\b", re.I)

_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _entropy(tokens: Sequence[str]) -> float:
    if not tokens:
        return 0.0
    counts = Counter(tokens)
    total = len(tokens)
    return -sum(c / total * math.log2(c / total) for c in counts.values())


def _is_test_path(path: str) -> bool:
    low = path.lower()
    return "test" in low or "/spec" in low or low.endswith((".test.js", ".spec.ts"))


def added_text(diffs: Sequence[FileDiff]) -> str:
    return "\n".join(line for d in diffs for line in d.added_lines)


def extract_features(diffs: Sequence[FileDiff]) -> Dict[str, float]:
    added: List[str] = [l for d in diffs for l in d.added_lines]
    removed: List[str] = [l for d in diffs for l in d.removed_lines]
    hunk_sizes = [len(h.added) + len(h.removed) for d in diffs for h in d.hunks]
    added_blob = "\n".join(added)
    removed_blob = "\n".join(removed)

    feats: Dict[str, float] = {
        "n_files": float(len(diffs)),
        "n_hunks": float(len(hunk_sizes)),
        "lines_added": float(len(added)),
        "lines_removed": float(len(removed)),
        "churn": float(len(added) + len(removed)),
        "max_hunk_size": float(max(hunk_sizes, default=0)),
        "sensitive_path_files": float(
            sum(any(t in d.path.lower() for t in SENSITIVE_PATH_TERMS) for d in diffs)
        ),
        "test_file_ratio": (sum(_is_test_path(d.path) for d in diffs) / len(diffs)) if diffs else 0.0,
        "added_token_entropy": _entropy(_TOKEN.findall(added_blob)),
        "sanitizer_added": float(len(SANITIZER.findall(added_blob))),
        "sanitizer_removed": float(len(SANITIZER.findall(removed_blob))),
    }
    for name, pat in DANGEROUS_API.items():
        n_add = sum(1 for l in added if pat.search(l))
        n_rem = sum(1 for l in removed if pat.search(l))
        feats[f"api_{name}_added"] = float(n_add)
        feats[f"api_{name}_delta"] = float(n_add - n_rem)
    feats["api_total_added"] = sum(v for k, v in feats.items() if k.endswith("_added") and k.startswith("api_") and k != "api_total_added")
    return feats


FEATURE_NAMES = tuple(extract_features([]).keys())


CATEGORY_BY_API = {
    "exec": "command-injection",
    "deserialize": "unsafe-deserialization",
    "sql": "sql-injection",
    "crypto": "weak-crypto",
    "net": "unsafe-network-call",
    "fs": "path-traversal",
    "xss": "xss",
    "secret": "hardcoded-secret",
}


def risk_category(feats: "dict[str, float]") -> str:
    """Dominant risk category of a change, from which dangerous-API family it adds most."""
    best = max(CATEGORY_BY_API, key=lambda k: feats[f"api_{k}_added"])
    if feats[f"api_{best}_added"] > 0:
        return CATEGORY_BY_API[best]
    if feats["sensitive_path_files"] > 0:
        return "auth-sensitive-area"
    if feats["sanitizer_removed"] > feats["sanitizer_added"]:
        return "validation-removed"
    return "general"
