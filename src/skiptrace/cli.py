from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

import click
import typer
from rich.console import Console
from rich.table import Table

from .adapters import ADAPTERS, select_adapters, select_batch_adapters
from .config import load_config
from .docker_runner import pull_images
from .models import ExecutionKind, IdentifierType, SearchQuery
from .orchestrator import run_batch
from .presets import get_preset, load_presets
from .reporting import write_report
from .validation import normalize

app = typer.Typer(
    help="Consent-based local OSINT and breach exposure searches.",
    invoke_without_command=True,
    no_args_is_help=False,
)
search_app = typer.Typer(help="Run a consent-confirmed search.")
tools_app = typer.Typer(help="Inspect available adapters.")
images_app = typer.Typer(help="Manage curated Docker images.")
presets_app = typer.Typer(help="Inspect and run searches from presets.json.")
app.add_typer(search_app, name="search")
app.add_typer(tools_app, name="tools")
app.add_typer(images_app, name="images")
app.add_typer(presets_app, name="presets")
console = Console()


@app.callback()
def main(
    ctx: typer.Context,
    concurrency: Optional[int] = typer.Option(None, min=1, help="Maximum simultaneous adapter jobs."),
    timeout: Optional[int] = typer.Option(None, min=1, help="Per-adapter timeout in seconds."),
    output_dir: Optional[Path] = typer.Option(None, help="Directory for the Markdown report."),
    tool: Optional[List[str]] = typer.Option(None, "--tool", help="Repeat to filter adapters for the batch."),
):
    """Run the interactive questionnaire when no subcommand is supplied."""
    if ctx.invoked_subcommand is not None:
        return
    _interactive(concurrency, timeout, output_dir, tool)


def _interactive(concurrency, timeout, output_dir, tool):
    unknown = sorted(set(tool or ()) - set(ADAPTERS))
    if unknown:
        raise typer.BadParameter("unknown tool(s): " + ", ".join(unknown))
    queries = []
    seen = set()
    choices = [item.value for item in IdentifierType] + ["preset", "done"]
    while True:
        selected = typer.prompt("Select input", type=click.Choice(choices, case_sensitive=False)).lower()
        if selected == "done":
            break
        if selected == "preset":
            try:
                presets = load_presets()
            except ValueError as exc:
                raise typer.BadParameter(str(exc)) from exc
            if not presets:
                console.print("[yellow]No presets configured.[/yellow]")
                continue
            preset_names = [preset.name for preset in presets]
            preset_name = typer.prompt(
                "Select preset", type=click.Choice(preset_names, case_sensitive=True)
            )
            preset = next(item for item in presets if item.name == preset_name)
            added = _add_queries(queries, seen, preset.queries)
            console.print("Added [bold]{}[/bold] queries from preset [bold]{}[/bold].".format(added, preset.name))
            continue
        identifier_type = IdentifierType(selected)
        value = typer.prompt("Enter {} value".format(selected))
        try:
            normalized = normalize(identifier_type, value)
        except ValueError as exc:
            console.print("[red]Invalid {}:[/red] {}".format(selected, exc))
            continue
        key = (identifier_type, normalized)
        if key in seen:
            console.print("[yellow]Already included; duplicate skipped.[/yellow]")
            continue
        _add_queries(queries, seen, [SearchQuery(identifier_type, normalized)])
        console.print("Added [bold]{}: {}[/bold]".format(selected, normalized))

    if not queries:
        console.print("[yellow]No queries entered; nothing to run.[/yellow]")
        raise typer.Exit(1)
    console.print("\n[bold]Queries to run:[/bold]")
    for query in queries:
        console.print("- {}: {}".format(query.identifier_type.value, query.value))
    if not typer.confirm("\nConfirm you have authorization and consent for every listed query?", default=False):
        console.print("Consent declined; no searches were run.")
        raise typer.Exit(1)

    try:
        config = load_config(concurrency, timeout, output_dir)
        query_adapters = [(query, select_batch_adapters(query.identifier_type, tool)) for query in queries]
        if tool and not any(adapters for _, adapters in query_adapters):
            raise ValueError("selected tools are not compatible with any entered query")
        _execute(query_adapters, config)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc


def _add_queries(queries, seen, new_queries):
    added = 0
    for query in new_queries:
        key = (query.identifier_type, query.value)
        if key in seen:
            continue
        seen.add(key)
        queries.append(query)
        added += 1
    return added


def _execute(query_adapters, config):
    started_at = datetime.now(timezone.utc)
    try:
        report = run_batch(
            query_adapters, dict(config.env), config.concurrency, config.timeout, started_at=started_at
        )
        path = write_report(report, config.output_dir)
    except FileExistsError as exc:
        raise typer.BadParameter("a report already exists for this run timestamp") from exc
    except Exception as exc:
        console.print("[red]Search failed:[/red] {}".format(exc))
        raise typer.Exit(1)
    console.print("Report written to [bold]{}[/bold]".format(path))


def _search(
    identifier_type: IdentifierType,
    value: str,
    confirm_consent: bool,
    concurrency: Optional[int],
    timeout: Optional[int],
    output_dir: Optional[Path],
    tool: Optional[List[str]],
):
    if not confirm_consent:
        raise typer.BadParameter("--confirm-consent is required for every search")
    try:
        normalized = normalize(identifier_type, value)
        config = load_config(concurrency, timeout, output_dir)
        adapters = select_adapters(identifier_type, tool)
        _execute([(SearchQuery(identifier_type, normalized), adapters)], config)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc


def search_options(identifier_type):
    def command(
        value: str,
        confirm_consent: bool = typer.Option(False, "--confirm-consent", help="Confirm authorization and consent."),
        concurrency: Optional[int] = typer.Option(None, min=1),
        timeout: Optional[int] = typer.Option(None, min=1),
        output_dir: Optional[Path] = typer.Option(None),
        tool: Optional[List[str]] = typer.Option(None, "--tool", help="Repeat to select compatible adapters."),
    ):
        _search(identifier_type, value, confirm_consent, concurrency, timeout, output_dir, tool)
    command.__name__ = identifier_type.value
    return command


for _type in IdentifierType:
    search_app.command(name=_type.value)(search_options(_type))


@presets_app.command("list")
def presets_list():
    """List configured presets without displaying their query values."""
    try:
        presets = load_presets()
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    table = Table("Preset", "Queries")
    for preset in presets:
        table.add_row(preset.name, str(len(preset.queries)))
    console.print(table)


@presets_app.command("run")
def presets_run(
    name: str,
    confirm_consent: bool = typer.Option(False, "--confirm-consent", help="Confirm authorization and consent."),
):
    """Run a named preset after fresh consent confirmation."""
    if not confirm_consent:
        raise typer.BadParameter("--confirm-consent is required for every search")
    try:
        preset = get_preset(name)
        config = load_config()
        query_adapters = [
            (query, select_batch_adapters(query.identifier_type))
            for query in preset.queries
        ]
        _execute(query_adapters, config)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc


@tools_app.command("list")
def tools_list():
    table = Table("Tool", "Kind", "Category", "Supports", "Required environment", "Image")
    for adapter in ADAPTERS.values():
        table.add_row(adapter.name, adapter.execution_kind.value, adapter.category.value,
                      ", ".join(sorted(item.value for item in adapter.supported_types)),
                      ", ".join(adapter.required_env) or "-", adapter.image or "-")
    console.print(table)


@images_app.command("pull")
def images_pull():
    docker_adapters = [a for a in ADAPTERS.values() if a.execution_kind == ExecutionKind.DOCKER]
    try:
        for image in pull_images(docker_adapters):
            console.print("Pulled {}".format(image))
    except Exception as exc:
        console.print("[red]Image pull failed:[/red] {}".format(exc))
        raise typer.Exit(1)


if __name__ == "__main__":
    app()
