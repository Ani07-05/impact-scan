"""`impact-scan risk`: rank git changes by security risk with a calibrated ML model."""

from __future__ import annotations

import json
import os
from dataclasses import asdict
from pathlib import Path
from typing import List, Optional

import typer
from rich.console import Console
from rich.table import Table

risk_app = typer.Typer(help="ML change-risk prioritization: which commits deserve security review first.")
data_app = typer.Typer(help="Build labeled training corpora.")
risk_app.add_typer(data_app, name="data")
console = Console()

DEFAULT_MODEL_DIR = Path(os.environ.get("IMPACT_SCAN_RISK_MODEL", Path.home() / ".cache" / "impact-scan" / "risk-model"))
DEFAULT_CACHE = Path.home() / ".cache" / "impact-scan" / "corpus"


def _fail(message: str) -> "typer.Exit":
    console.print(f"[red]error:[/red] {message}")
    return typer.Exit(2)


@data_app.command("build")
def data_build(
    out: Path = typer.Option(Path("corpus.jsonl"), "--out", "-o", help="JSONL output path"),
    ecosystem: List[str] = typer.Option(["PyPI"], "--ecosystem", "-e", help="OSV ecosystem (PyPI, npm)"),
    max_repos: int = typer.Option(60, help="Repos with the most advisories are used first"),
    workers: int = typer.Option(6),
    min_advisories: int = typer.Option(2, help="Skip repos with fewer advisories (too few positives)"),
    max_advisories: int = typer.Option(60, help="Skip repos with more advisories (giant monorepos clone slowly)"),
    cache: Path = typer.Option(DEFAULT_CACHE, help="Where bare clones are kept"),
):
    """OSV advisories -> fix commits -> SZZ blame -> labeled commits."""
    from impact_scan.ml.corpus import build_corpus
    from impact_scan.ml.dataset import dump_jsonl
    from impact_scan.ml.osv import download_ecosystem, load_advisories

    advisories = []
    for eco in ecosystem:
        console.print(f"Fetching OSV {eco} advisories...")
        zip_path = download_ecosystem(eco, cache / f"osv-{eco}.zip")
        advisories += [a for a in load_advisories(zip_path, eco) if a.fix_commits]
    console.print(f"{len(advisories)} advisories reference GitHub fix commits. Cloning up to {max_repos} repos.")
    samples, status = build_corpus(
        advisories, cache / "repos", max_repos, workers,
        min_advisories=min_advisories, max_advisories=max_advisories,
    )
    for repo, line in status.items():
        console.print(f"  {repo}: {line}")
    dump_jsonl(samples, out)
    console.print(f"[green]{len(samples)} samples, {sum(s.label for s in samples)} positive -> {out}[/green]")


@data_app.command("labelsheet")
def data_labelsheet(
    corpus: Path = typer.Argument(..., exists=True),
    out: Path = typer.Option(Path("label-audit"), "--out", "-o"),
    n: int = typer.Option(100, help="Positives to audit"),
    ecosystem: str = typer.Option("PyPI", "--ecosystem", "-e"),
    cache: Path = typer.Option(DEFAULT_CACHE, help="Cache used by `data build` (bare clones and OSV zip)"),
    seed: int = typer.Option(0),
):
    """Sample positives and write sheet.csv + cases.md for a manual label-precision audit."""
    from impact_scan.ml.dataset import load_jsonl
    from impact_scan.ml.labelcheck import build_sheet, sample_positives
    from impact_scan.ml.osv import load_advisories

    advisories = [a for a in load_advisories(cache / f"osv-{ecosystem}.zip", ecosystem) if a.fix_commits]
    picks = sample_positives(load_jsonl(corpus), n, seed=seed)
    count = build_sheet(picks, cache / "repos", advisories, out)
    console.print(f"[green]{count} cases -> {out}/cases.md, fill verdicts in {out}/sheet.csv[/green]")


@data_app.command("labelscore")
def data_labelscore(sheet: Path = typer.Argument(..., exists=True)):
    """Label precision (with 95% Wilson CI) from a filled-in sheet.csv."""
    from impact_scan.ml.labelcheck import score_sheet

    try:
        result = score_sheet(sheet)
    except ValueError as e:
        raise _fail(str(e))
    console.print(json.dumps(result, indent=2, default=str))


@risk_app.command("train")
def train(
    corpus: Path = typer.Argument(..., exists=True, help="JSONL from `risk data build`"),
    out: Path = typer.Option(DEFAULT_MODEL_DIR, "--out", "-o"),
    alpha: float = typer.Option(0.1, help="Conformal miscoverage level per class"),
    seed: int = typer.Option(0),
    cv_folds: int = typer.Option(5, help="Grouped CV folds for the model card (0 to skip; slower)"),
):
    """Train on some repos, calibrate on others, report on repos never seen."""
    from impact_scan.ml import artifact
    from impact_scan.ml.dataset import load_jsonl
    from impact_scan.ml.training import train_and_evaluate

    samples = load_jsonl(corpus)
    try:
        model, card = train_and_evaluate(samples, alpha, seed, cv_folds)
    except ValueError as e:
        raise _fail(str(e))
    artifact.save(model, out, card)
    _print_card(card)
    console.print(f"[green]model saved to {out}[/green]")


def _print_card(card: dict) -> None:
    table = Table(title="Unseen-repository evaluation")
    for col in ("scorer", "PR-AUC", "Recall@20%", "Recall@20%LOC"):
        table.add_column(col)
    for name, m in card["metrics_unseen_repos"].items():
        table.add_row(name, f"{m['pr_auc']:.3f}", f"{m['recall@20%']:.2f}", f"{m['recall@20%LOC']:.2f}")
    console.print(table)
    cv = card.get("cross_validation")
    if cv:
        console.print(f"Grouped CV over {cv['n_repos']} repos (chance {card['design'].split('= ')[-1]}), 95% CI over repos:")
        for name, m in cv["scorers"].items():
            p = m["pr_auc"]
            console.print(f"  {name:8s} PR-AUC {p['mean']:.3f} [{p['lo']:.3f}, {p['hi']:.3f}]")
    c = card["conformal"]
    console.print(
        f"Conformal (alpha={card['alpha']}): coverage vuln={c['coverage_class1']:.2f} clean={c['coverage_class0']:.2f}, "
        f"abstain rate={c['abstain_rate']:.2f}"
    )


@risk_app.command("card")
def card(model_dir: Path = typer.Option(DEFAULT_MODEL_DIR, "--model")):
    """Show how the model was trained and how well it did."""
    from impact_scan.ml import artifact

    try:
        _, c = artifact.load(model_dir)
    except FileNotFoundError:
        raise _fail(f"no model at {model_dir}; run `impact-scan risk train`")
    _print_card(c)
    console.print(json.dumps({k: c[k] for k in ("n_samples", "n_positive", "corpus_sha256", "environment", "limitations")}, indent=2))


@risk_app.command("score")
def score(
    rev_range: str = typer.Argument("origin/main..HEAD", help="Git revision range to score"),
    repo: Path = typer.Option(Path("."), "--repo", "-r"),
    model_dir: Path = typer.Option(DEFAULT_MODEL_DIR, "--model"),
    fmt: str = typer.Option("table", "--format", "-f", help="table | json | markdown"),
    limit: int = typer.Option(200, help="Max commits to score"),
    fail_on: Optional[str] = typer.Option(None, help="Exit 1 if any commit is at this decision: high | uncertain"),
):
    """Rank commits in a range by calibrated vulnerability-introduction risk."""
    from impact_scan.ml import artifact
    from impact_scan.ml.render import BADGE, to_markdown
    from impact_scan.ml.service import read_changes, score_changes

    try:
        model, _ = artifact.load(model_dir)
    except FileNotFoundError:
        raise _fail(f"no model at {model_dir}; run `impact-scan risk train` (see docs/RISK.md)")
    except artifact.UntrustedModelError as e:
        raise _fail(f"refusing to load model: {e}")
    try:
        changes = read_changes(repo, rev_range, limit)
    except Exception as e:
        raise _fail(f"cannot read {rev_range} in {repo}: {e}")
    results = score_changes(model, changes)

    if fmt == "json":
        typer.echo(json.dumps([asdict(r) for r in results], indent=2))
    elif fmt == "markdown":
        typer.echo(to_markdown(results))
    else:
        table = Table(title=f"Change risk for {rev_range}")
        for col in ("risk", "score", "commit", "category", "subject"):
            table.add_column(col)
        for r in results[:25]:
            table.add_row(BADGE[r.decision], f"{r.probability:.2f}", r.sha[:8], r.category, r.subject[:60])
        console.print(table)

    if fail_on and any(r.decision in ({"high"} if fail_on == "high" else {"high", "uncertain"}) for r in results):
        raise typer.Exit(1)
