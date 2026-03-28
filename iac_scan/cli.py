"""CLI entry point for iac-scan."""

from __future__ import annotations

import json
import sys
from dataclasses import asdict
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table
from rich import box

from .rules import (
    Finding,
    check_compose,
    check_dockerfile,
    discover_files,
)

console = Console()
err_console = Console(stderr=True)

_SEVERITY_STYLE = {
    "PASS": "bold green",
    "WARN": "bold yellow",
    "FAIL": "bold red",
}


def _render_table(findings: list[Finding]) -> None:
    if not findings:
        return

    # Group by file
    by_file: dict[str, list[Finding]] = {}
    for f in findings:
        by_file.setdefault(f.file, []).append(f)

    for fname, file_findings in by_file.items():
        table = Table(
            title=f"[bold]{fname}[/bold]",
            box=box.ROUNDED,
            show_header=True,
            header_style="bold cyan",
            expand=False,
        )
        table.add_column("Rule", style="dim", width=8)
        table.add_column("Result", width=6)
        table.add_column("Check", min_width=30)
        table.add_column("Detail")

        for f in file_findings:
            style = _SEVERITY_STYLE.get(f.severity, "")
            loc = f" (line {f.line})" if f.line else ""
            table.add_row(
                f.rule_id,
                f"[{style}]{f.severity}[/{style}]",
                f.title + loc,
                f.detail or "",
            )

        console.print(table)
        console.print()


def _render_json(findings: list[Finding]) -> None:
    data = [asdict(f) for f in findings]
    click.echo(json.dumps(data, indent=2))


def _summary(findings: list[Finding]) -> tuple[int, int, int]:
    passes = sum(1 for f in findings if f.severity == "PASS")
    warns = sum(1 for f in findings if f.severity == "WARN")
    fails = sum(1 for f in findings if f.severity == "FAIL")
    return passes, warns, fails


@click.command()
@click.argument("target", default=".", type=click.Path(exists=True))
@click.option("--json", "as_json", is_flag=True, help="Output results as JSON.")
@click.option(
    "--no-pass",
    is_flag=True,
    help="Suppress PASS findings from the report.",
)
def main(target: str, as_json: bool, no_pass: bool) -> None:
    """Scan Dockerfiles and docker-compose files for security misconfigurations."""

    target_path = Path(target)
    dockerfiles, compose_files = discover_files(target_path)

    if not dockerfiles and not compose_files:
        err_console.print(
            "[yellow]No Dockerfiles or docker-compose files found.[/yellow]"
        )
        sys.exit(0)

    all_findings: list[Finding] = []

    for df in dockerfiles:
        all_findings.extend(check_dockerfile(df))

    for cf in compose_files:
        all_findings.extend(check_compose(cf))

    visible = [f for f in all_findings if not (no_pass and f.severity == "PASS")]

    if as_json:
        _render_json(visible)
    else:
        _render_table(visible)
        passes, warns, fails = _summary(all_findings)
        console.print(
            f"[bold]Summary:[/bold] "
            f"[green]{passes} PASS[/green]  "
            f"[yellow]{warns} WARN[/yellow]  "
            f"[red]{fails} FAIL[/red]  "
            f"across {len(dockerfiles)} Dockerfile(s) and {len(compose_files)} compose file(s)"
        )

    _, _, fails = _summary(all_findings)
    sys.exit(1 if fails else 0)
