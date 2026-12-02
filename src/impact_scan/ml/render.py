"""Plain-text and markdown renderers for ChangeRisk results."""

from __future__ import annotations

from typing import List, Sequence

from .service import ChangeRisk

BADGE = {"high": "HIGH", "uncertain": "REVIEW", "low": "low"}


def to_markdown(results: Sequence[ChangeRisk], limit: int = 10) -> str:
    shown = [r for r in results if r.decision != "low"][:limit]
    counts = {d: sum(r.decision == d for r in results) for d in BADGE}
    lines: List[str] = [
        "### Impact Scan: change risk",
        f"{len(results)} commits scored: **{counts['high']} high**, {counts['uncertain']} need review, {counts['low']} low.",
        "",
    ]
    if not shown:
        return "\n".join(lines + ["No commits need extra security attention."])
    lines += ["| Risk | Commit | Category | Why |", "|---|---|---|---|"]
    for r in shown:
        why = ", ".join(n for n, _ in r.reasons[:3]) or "-"
        lines.append(f"| {BADGE[r.decision]} {r.probability:.2f} | `{r.sha[:8]}` {r.subject[:60]} | {r.category} | {why} |")
    for r in shown:
        if r.hunks:
            lines += ["", f"<details><summary><code>{r.sha[:8]}</code> influential hunks</summary>", ""]
            lines += [f"- `{h.path}:{h.line}` ({h.influence:+.2f}) `{h.snippet}`" for h in r.hunks]
            lines += ["", "</details>"]
    lines += ["", "<sub>Scores are relative rankings, not probabilities of a real vulnerability. Decisions come from conformal calibration.</sub>"]
    return "\n".join(lines)
