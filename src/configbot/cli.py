"""Command line entrypoint.

Subcommands are added as milestones land; this module stays a thin shell that
parses arguments and delegates, so the same logic is reachable from the web API.
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import TYPE_CHECKING

import typer
from rich.console import Console
from rich.table import Table

from configbot import __version__
from configbot.config import get_settings

if TYPE_CHECKING:
    from configbot.engine.planner import PlanResult

app = typer.Typer(
    name="configbot",
    help="GitOps control plane for self-hosted configuration files.",
    no_args_is_help=True,
    add_completion=False,
)
db_app = typer.Typer(name="db", help="Database maintenance.", no_args_is_help=True)
app.add_typer(db_app)
repo_app = typer.Typer(name="repo", help="Config repo operations.", no_args_is_help=True)
app.add_typer(repo_app)
user_app = typer.Typer(name="user", help="Web UI accounts.", no_args_is_help=True)
app.add_typer(user_app)

console = Console()
err_console = Console(stderr=True)


def _configure_logging(level: str) -> None:
    logging.basicConfig(
        level=level.upper(),
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


@app.callback()
def main(
    ctx: typer.Context,
    log_level: str = typer.Option(None, "--log-level", help="DEBUG, INFO, WARNING, ERROR."),
) -> None:
    settings = get_settings()
    _configure_logging(log_level or settings.log_level)
    ctx.obj = settings


@app.command()
def version() -> None:
    """Print the configbot version."""
    console.print(f"configbot {__version__}")


@app.command()
def doctor() -> None:
    """Report resolved settings and check the local environment."""
    settings = get_settings()

    table = Table(title="configbot configuration", show_lines=False)
    table.add_column("setting", style="cyan", no_wrap=True)
    table.add_column("value")

    rows: list[tuple[str, str]] = [
        ("data_dir", str(settings.data_dir.resolve())),
        ("database", str(settings.db_path)),
        ("checkout_dir", str(settings.checkout_dir)),
        ("repo_url", settings.repo_url or "[dim]unset[/dim]"),
        ("repo_branch", settings.repo_branch),
        ("poll_interval", f"{settings.poll_interval}s"),
        ("secret_backend", settings.secret_backend),
        ("bind", f"{settings.bind_host}:{settings.bind_port}"),
        ("backup_retain", str(settings.backup_retain)),
    ]
    for key, value in rows:
        table.add_row(key, value)
    console.print(table)

    problems: list[str] = []

    if settings.secret_backend == "bitwarden":  # noqa: S105 — a backend name, not a credential
        if settings.bws_access_token is None:
            problems.append("secret_backend is 'bitwarden' but bws_access_token is unset")
        if settings.bws_organization_id is None:
            problems.append(
                "secret_backend is 'bitwarden' but bws_organization_id is unset "
                "(required to list projects and secrets)"
            )
        try:
            import bitwarden_sdk  # noqa: F401
        except ImportError:
            problems.append(
                "secret_backend is 'bitwarden' but the SDK is missing "
                "(install the 'bitwarden' extra)"
            )

    if settings.repo_ssh_key is not None and not settings.repo_ssh_key.is_file():
        problems.append(f"repo_ssh_key does not exist: {settings.repo_ssh_key}")

    if problems:
        err_console.print("\n[bold red]Problems:[/bold red]")
        for p in problems:
            err_console.print(f"  [red]![/red] {p}")
        raise typer.Exit(1)

    console.print("\n[green]OK[/green] — no problems found.")


@repo_app.command("validate")
def repo_validate(
    path: Path = typer.Argument(None, help="Repo directory. Defaults to the configured checkout."),
) -> None:
    """Parse and validate a config repo, printing what it resolves to."""
    from configbot.repo import LoadError, load_inventory

    settings = get_settings()
    root = path or settings.checkout_dir

    try:
        inventory = load_inventory(root)
    except LoadError as exc:
        err_console.print(f"[bold red]{len(exc.problems)} problem(s)[/bold red] in {root}:")
        for problem in exc.problems:
            err_console.print(f"  [red]![/red] {problem}")
        raise typer.Exit(1) from None

    targets = inventory.targets()

    table = Table(title=f"{root}", show_lines=False)
    table.add_column("host", style="cyan")
    table.add_column("bundle", style="magenta")
    table.add_column("files", justify="right")
    table.add_column("actions", justify="right")
    for target in targets:
        table.add_row(
            target.host.id,
            target.bundle.name,
            str(len(target.bundle.files)),
            str(len(target.bundle.actions)),
        )
    console.print(table)
    console.print(
        f"[green]OK[/green] — {len(inventory.hosts)} host(s), "
        f"{len(inventory.bundles)} bundle(s), {len(targets)} target(s)."
    )


@repo_app.command("sync")
def repo_sync() -> None:
    """Clone or fast-forward the checkout to the configured branch."""
    from configbot.repo.git import GitError, GitRepo

    settings = get_settings()
    if not settings.repo_url:
        err_console.print("[red]repo_url is not configured[/red]")
        raise typer.Exit(1)

    settings.ensure_dirs()
    repo = GitRepo(
        settings.checkout_dir,
        url=settings.repo_url,
        branch=settings.repo_branch,
        ssh_key=settings.repo_ssh_key,
    )

    try:
        commit = asyncio.run(repo.sync())
    except GitError as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from None

    console.print(f"[green]OK[/green] — at {commit.short_sha} “{commit.subject}”")


@app.command()
def render(
    bundle: str = typer.Option(None, "--bundle", "-b", help="Only this bundle."),
    host: str = typer.Option(None, "--host", "-h", help="Only this host."),
    repo: Path = typer.Option(None, "--repo", help="Repo directory."),
) -> None:
    """Render bundles and print the redacted output.

    Only ever prints the redacted render — secret values are never written to a
    terminal, a pipe, or a shell history file.
    """
    from configbot.render.engine import Renderer, RenderError
    from configbot.render.secrets import SecretError, build_provider
    from configbot.repo import LoadError, load_inventory

    settings = get_settings()
    root = repo or settings.checkout_dir

    try:
        inventory = load_inventory(root)
    except LoadError as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from None

    provider = build_provider(
        settings.secret_backend,
        access_token=(
            settings.bws_access_token.get_secret_value() if settings.bws_access_token else None
        ),
        organization_id=settings.bws_organization_id,
        state_file=str(settings.bws_state_file) if settings.bws_state_file else None,
        cache_ttl=settings.secret_cache_ttl,
    )
    renderer = Renderer(root, inventory, provider)

    targets = [
        t
        for t in inventory.targets()
        if (bundle is None or t.bundle.name == bundle) and (host is None or t.host.id == host)
    ]
    if not targets:
        err_console.print("[yellow]no targets matched[/yellow]")
        raise typer.Exit(1)

    async def _run() -> None:
        for target in targets:
            rendered = await renderer.render_bundle(target)
            for file in rendered.files:
                marker = " [yellow](contains secrets)[/yellow]" if file.has_secrets else ""
                console.rule(f"[cyan]{target.host.id}[/cyan] {file.dest}{marker}")
                console.print(file.redacted, highlight=False, markup=False, end="")
        await provider.close()

    try:
        asyncio.run(_run())
    except (RenderError, SecretError) as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from None


def _change_style(change: str) -> str:
    return {
        "create": "[green]+ create[/green]",
        "update": "[yellow]~ update[/yellow]",
        "nochange": "[dim]  ok[/dim]",
        "orphan": "[magenta]? orphan[/magenta]",
        "delete": "[red]- delete[/red]",
    }.get(change, change)


def _print_plan(result: PlanResult, *, show_diffs: bool) -> None:
    for host in result.hosts:
        if host.error:
            err_console.print(f"[red]{host.host_id}: {host.error}[/red]")
            continue

        table = Table(title=host.host_id, show_lines=False, title_justify="left")
        table.add_column("", width=9)
        table.add_column("bundle", style="magenta")
        table.add_column("path")
        table.add_column("notes", style="dim")

        for file in host.files:
            table.add_row(
                _change_style(file.change.value),
                file.bundle,
                file.dest,
                ", ".join(file.notes),
            )
        for orphan in host.orphans:
            table.add_row(
                _change_style("delete" if orphan.will_delete else "orphan"),
                orphan.bundle,
                orphan.dest,
                "will be deleted" if orphan.will_delete else "left in place (prune is off)",
            )
        console.print(table)

        for action in host.actions:
            mark = "[green]will run[/green]" if action.will_run else "[dim]skipped[/dim]"
            console.print(f"  action {action.name!r} ({action.bundle}): {mark}")

        if show_diffs:
            for file in host.files:
                if file.diff:
                    console.rule(f"[cyan]{file.dest}")
                    console.print(file.diff, highlight=False, markup=False, end="")

    pending = sum(1 for f in result.files if f.changed)
    deletions = sum(1 for o in result.orphans if o.will_delete)
    console.print(f"\n[bold]{pending} change(s), {deletions} deletion(s) pending[/bold]")
    for error in result.errors:
        err_console.print(f"[red]{error}[/red]")


@app.command()
def plan(
    repo: Path = typer.Option(None, "--repo", help="Repo directory. Defaults to the checkout."),
    diff: bool = typer.Option(False, "--diff", "-d", help="Show the full diff for each change."),
    save: bool = typer.Option(True, "--save/--no-save", help="Persist the plan for `apply`."),
) -> None:
    """Show what would change on each host. Touches nothing."""
    from configbot.service import ConfigbotService, ServiceError

    async def _run() -> int:
        service = ConfigbotService()
        try:
            result = await service.compute_plan(repo)
            _print_plan(result, show_diffs=diff)
            if save:
                plan_id = await service.store_plan(result)
                console.print(f"saved as plan [cyan]#{plan_id}[/cyan]")
                if result.has_changes and result.ok:
                    console.print(f"apply with: [bold]configbot apply {plan_id}[/bold]")
            return 0 if result.ok else 1
        finally:
            await service.close()

    try:
        raise typer.Exit(asyncio.run(_run()))
    except ServiceError as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from None


@app.command()
def apply(
    plan_id: int | None = typer.Argument(None, help="Plan to apply. Defaults to the pending one."),
    repo: Path = typer.Option(None, "--repo", help="Repo directory. Defaults to the checkout."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip the confirmation prompt."),
) -> None:
    """Apply a saved plan.

    The plan is re-rendered and re-verified first; if anything changed since it
    was made, the apply is refused rather than silently applying something else.
    """
    from configbot.service import ConfigbotService, ServiceError

    async def _run() -> int:
        service = ConfigbotService()
        try:
            target = plan_id
            if target is None:
                pending = await service.pending_plan()
                if pending is None:
                    err_console.print(
                        "[yellow]no pending plan; run `configbot plan` first[/yellow]"
                    )
                    return 1
                target = pending.id
                console.print(
                    f"applying pending plan [cyan]#{target}[/cyan] "
                    f"({pending.creates} create, {pending.updates} update)"
                )

            if not yes and not typer.confirm("Apply this plan to live hosts?"):
                console.print("aborted")
                return 1

            run_id, outcome = await service.apply_plan(target, triggered_by="cli", root=repo)
            console.print(
                f"run [cyan]#{run_id}[/cyan]: {outcome.files_written} file(s) written, "
                f"{outcome.files_deleted} deleted, {outcome.actions_run} action(s) run"
            )
            for failure in outcome.failures:
                err_console.print(f"  [red]![/red] {failure}")
            return 0 if outcome.ok else 1
        finally:
            await service.close()

    try:
        raise typer.Exit(asyncio.run(_run()))
    except ServiceError as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from None


@app.command()
def serve(
    host: str = typer.Option(None, "--host", help="Bind address."),
    port: int = typer.Option(None, "--port", help="Bind port."),
    reload: bool = typer.Option(False, "--reload", help="Auto-reload on code changes."),
) -> None:
    """Run the web UI and API."""
    import uvicorn

    settings = get_settings()
    settings.ensure_dirs()

    bind_host = host or settings.bind_host
    bind_port = port or settings.bind_port

    console.print(f"configbot listening on [cyan]http://{bind_host}:{bind_port}[/cyan]")
    if bind_host not in ("127.0.0.1", "localhost") and not settings.cookie_secure:
        err_console.print(
            "[yellow]warning:[/yellow] bound beyond localhost with cookie_secure=false. "
            "Put it behind HTTPS and set cookie_secure=true."
        )

    uvicorn.run(
        "configbot.web.app:create_app",
        factory=True,
        host=bind_host,
        port=bind_port,
        reload=reload,
        log_level=settings.log_level.lower(),
    )


@user_app.command("set-password")
def user_set_password(
    username: str = typer.Option("admin", "--username", "-u"),
) -> None:
    """Create the web account, or change its password.

    Until this is run there is no account, and the UI cannot be signed into —
    configbot never ships a default credential.
    """
    from configbot.db.session import get_database
    from configbot.web.auth import AuthService

    password = typer.prompt("New password", hide_input=True, confirmation_prompt=True)
    if len(password) < 12:
        err_console.print("[red]password must be at least 12 characters[/red]")
        raise typer.Exit(1)

    async def _run() -> None:
        settings = get_settings()
        db = get_database(settings)
        await db.create_all()
        await AuthService(db, settings).set_password(username, password)
        await db.dispose()

    asyncio.run(_run())
    console.print(f"[green]OK[/green] — password set for [cyan]{username}[/cyan]")


@user_app.command("token")
def user_token(name: str = typer.Argument(..., help="A label for the token.")) -> None:
    """Mint an API token. Printed once and stored only as a hash."""
    from configbot.db.session import get_database
    from configbot.web.auth import AuthService

    async def _run() -> str:
        settings = get_settings()
        db = get_database(settings)
        await db.create_all()
        token = await AuthService(db, settings).create_api_token(name)
        await db.dispose()
        return token

    token = asyncio.run(_run())
    console.print(f"[green]{token}[/green]")
    console.print("[dim]Copy it now — it cannot be shown again.[/dim]")


@db_app.command("init")
def db_init() -> None:
    """Create the database schema from the current models."""
    from configbot.db.session import get_database

    async def _run() -> None:
        db = get_database()
        await db.create_all()
        await db.dispose()

    settings = get_settings()
    asyncio.run(_run())
    console.print(f"[green]OK[/green] — schema created at {settings.db_path}")


@db_app.command("upgrade")
def db_upgrade(revision: str = typer.Argument("head")) -> None:
    """Run Alembic migrations."""
    from alembic import command
    from alembic.config import Config

    settings = get_settings()
    settings.ensure_dirs()

    ini = Path(__file__).resolve().parents[2] / "alembic.ini"
    if not ini.is_file():
        err_console.print(f"[red]alembic.ini not found at {ini}[/red]")
        raise typer.Exit(1)

    cfg = Config(str(ini))
    command.upgrade(cfg, revision)
    console.print(f"[green]OK[/green] — migrated to {revision}")


if __name__ == "__main__":
    app()
