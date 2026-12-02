"""`impact-scan public-env`: find secrets exposed through client-side env prefixes."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from impact_scan.public_env import scan_bundle, scan_repo

console = Console()
ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def public_env(
    path: Path = typer.Argument(Path("."), exists=True, file_okay=False, help="Repository root"),
    bundle: Optional[Path] = typer.Option(None, "--bundle", "-b", exists=True, file_okay=False,
                                          help="Built client output (.next/static, dist, build) to search for leaked values"),
    fmt: str = typer.Option("table", "--format", "-f", help="table | json"),
    fail: bool = typer.Option(False, "--fail", help="Exit 1 when anything MEDIUM or worse is found"),
):
    """Find secrets that framework prefixes (NEXT_PUBLIC_, VITE_, PUBLIC_...) ship to every browser."""
    exposures, values = scan_repo(path)
    if bundle:
        exposures += scan_bundle(bundle, values)
    exposures.sort(key=lambda e: (ORDER[e.severity], e.path, e.line))

    if fmt == "json":
        typer.echo(json.dumps([asdict(e) for e in exposures], indent=2))
    elif not exposures:
        console.print("[green]No secret-looking client-exposed variables found.[/green]")
        if not bundle:
            console.print("Variables set only in a hosting dashboard are invisible here; pass --bundle with your build output.")
    else:
        table = Table(title="Client-exposed secrets")
        for col in ("severity", "where", "name", "why"):
            table.add_column(col)
        for e in exposures:
            table.add_row(e.severity, f"{e.path}:{e.line}" if e.line else e.path, e.name, e.reason)
        console.print(table)
    if fail and any(ORDER[e.severity] <= ORDER["MEDIUM"] for e in exposures):
        raise typer.Exit(1)
