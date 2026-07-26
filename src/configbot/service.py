"""The one place repo, render, plan, apply, and the database are wired together.

Both the CLI and the web API drive this object, so "plan from the terminal" and
"plan from the browser" cannot drift apart.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import delete, select
from sqlalchemy.orm import selectinload

from configbot.config import Settings, get_settings
from configbot.connectors import build_connector
from configbot.connectors.base import Connector
from configbot.db.models import (
    ChangeKind,
    HostState,
    LogLevel,
    ManagedFile,
    Plan,
    PlanAction,
    PlanItem,
    PlanStatus,
    Run,
    RunLog,
    RunStatus,
)
from configbot.db.session import Database, get_database
from configbot.engine.applier import Applier, ApplyOutcome, fingerprint
from configbot.engine.planner import Planner, PlanResult
from configbot.render.engine import Renderer
from configbot.render.secrets import SecretProvider, build_provider
from configbot.repo.git import CommitInfo, GitRepo
from configbot.repo.loader import LoadError, load_inventory
from configbot.repo.schema import HostSpec, Inventory

log = logging.getLogger(__name__)

LogObserver = Callable[[int, LogLevel, str | None, str], None]
"""Synchronous side-channel for live log lines: (run_id, level, host, message).

Used by the web layer to fan lines out to browsers. Deliberately sync and
non-failing — the database write is the authoritative record, and a slow or
broken observer must not be able to stall an apply.
"""


class ServiceError(Exception):
    """Something the user needs to fix — reported, not raised as a traceback."""


class ConfigbotService:
    def __init__(
        self,
        settings: Settings | None = None,
        database: Database | None = None,
        provider: SecretProvider | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.settings.ensure_dirs()
        self.db = database or get_database(self.settings)
        self._provider = provider

    # --- collaborators ------------------------------------------------------

    @property
    def provider(self) -> SecretProvider:
        if self._provider is None:
            token = self.settings.bws_access_token
            self._provider = build_provider(
                self.settings.secret_backend,
                access_token=token.get_secret_value() if token else None,
                organization_id=self.settings.bws_organization_id,
                state_file=(
                    str(self.settings.bws_state_file) if self.settings.bws_state_file else None
                ),
                cache_ttl=self.settings.secret_cache_ttl,
            )
        return self._provider

    def git(self) -> GitRepo:
        if not self.settings.repo_url:
            raise ServiceError("repo_url is not configured")
        return GitRepo(
            self.settings.checkout_dir,
            url=self.settings.repo_url,
            branch=self.settings.repo_branch,
            ssh_key=self.settings.repo_ssh_key,
        )

    async def sync_repo(self) -> CommitInfo:
        return await self.git().sync()

    def load(self, root: Path | None = None) -> Inventory:
        try:
            return load_inventory(root or self.settings.checkout_dir)
        except LoadError as exc:
            raise ServiceError(str(exc)) from None

    async def _connector(self, host: HostSpec) -> Connector:
        return await build_connector(host, self.provider, self.settings)

    # --- managed-file bookkeeping ------------------------------------------

    async def _managed_map(self) -> dict[tuple[str, str], set[str]]:
        async with self.db.session() as session:
            rows = (await session.scalars(select(ManagedFile))).all()
        out: dict[tuple[str, str], set[str]] = {}
        for row in rows:
            out.setdefault((row.host_id, row.bundle), set()).add(row.dest)
        return out

    async def _record_managed(self, host_id: str, bundle: str, dest: str, sha: str) -> None:
        async with self.db.session() as session:
            existing = await session.scalar(
                select(ManagedFile).where(
                    ManagedFile.host_id == host_id,
                    ManagedFile.bundle == bundle,
                    ManagedFile.dest == dest,
                )
            )
            if existing is None:
                session.add(ManagedFile(host_id=host_id, bundle=bundle, dest=dest, sha256=sha))
            else:
                existing.sha256 = sha
                existing.applied_at = datetime.now(UTC)

    async def _forget_managed(self, host_id: str, bundle: str, dest: str) -> None:
        async with self.db.session() as session:
            await session.execute(
                delete(ManagedFile).where(
                    ManagedFile.host_id == host_id,
                    ManagedFile.bundle == bundle,
                    ManagedFile.dest == dest,
                )
            )

    # --- planning -----------------------------------------------------------

    async def compute_plan(self, root: Path | None = None) -> PlanResult:
        """Render and diff without touching the database."""
        checkout = root or self.settings.checkout_dir
        inventory = self.load(checkout)
        renderer = Renderer(checkout, inventory, self.provider)

        managed = await self._managed_map()
        commit_sha, commit_subject = "", ""
        repo = GitRepo(checkout)
        if repo.is_cloned:
            head = await repo.head()
            commit_sha, commit_subject = head.sha, head.subject

        planner = Planner(
            inventory,
            renderer,
            self._connector,
            managed_lookup=lambda h, b: managed.get((h, b), set()),
        )
        return await planner.plan(commit_sha=commit_sha, commit_subject=commit_subject)

    async def store_plan(self, result: PlanResult) -> int:
        """Persist a plan and supersede any earlier pending one."""
        async with self.db.session() as session:
            stale = await session.scalars(select(Plan).where(Plan.status == PlanStatus.PENDING))
            for old in stale:
                old.status = PlanStatus.SUPERSEDED

            plan = Plan(
                commit_sha=result.commit_sha or "0" * 40,
                commit_subject=result.commit_subject,
                status=PlanStatus.ERROR if not result.ok else PlanStatus.PENDING,
                error="; ".join(result.errors + [h.error for h in result.hosts if h.error]) or None,
                creates=result.count(ChangeKind.CREATE),
                updates=result.count(ChangeKind.UPDATE),
                unchanged=result.count(ChangeKind.NOCHANGE),
                orphans=len(result.orphans),
            )

            for file in result.files:
                spec = file.rendered.spec
                plan.items.append(
                    PlanItem(
                        host_id=file.host_id,
                        bundle=file.bundle,
                        source=spec.src or "<inline>",
                        dest=file.dest,
                        change=file.change,
                        mode=spec.mode,
                        owner=spec.owner,
                        group=spec.group,
                        content_sha256=file.rendered.sha256,
                        remote_sha256=file.remote.sha256 if file.remote else None,
                        contains_secrets=file.rendered.has_secrets,
                        # Only the redacted render is ever persisted.
                        redacted_content=(
                            None if file.rendered.has_secrets else file.rendered.redacted
                        ),
                        redacted_diff=file.diff or ("; ".join(file.notes) or None),
                    )
                )

            for action in result.actions:
                plan.actions.append(
                    PlanAction(
                        host_id=action.host_id,
                        bundle=action.bundle,
                        name=action.name,
                        command=action.command,
                        will_run=action.will_run,
                        timeout=action.timeout,
                    )
                )

            session.add(plan)
            await session.flush()
            plan_id = plan.id

        await self._record_host_states(result)
        return plan_id

    async def _record_host_states(self, result: PlanResult) -> None:
        async with self.db.session() as session:
            for host_plan in result.hosts:
                state = await session.get(HostState, host_plan.host_id)
                if state is None:
                    state = HostState(host_id=host_plan.host_id)
                    session.add(state)
                state.last_checked_at = datetime.now(UTC)
                state.reachable = host_plan.reachable
                state.error = host_plan.error

    async def plan_and_store(self, root: Path | None = None) -> tuple[int, PlanResult]:
        result = await self.compute_plan(root)
        return await self.store_plan(result), result

    async def pending_plan(self) -> Plan | None:
        async with self.db.session() as session:
            plan: Plan | None = await session.scalar(
                select(Plan)
                .where(Plan.status == PlanStatus.PENDING)
                .order_by(Plan.created_at.desc())
                .limit(1)
            )
            return plan

    # --- applying -----------------------------------------------------------

    async def prepare_apply(
        self, plan_id: int, *, triggered_by: str = "cli"
    ) -> tuple[int, dict[str, str]]:
        """Validate the plan, mark it applying, and open a run.

        Split from :meth:`execute_apply` so the web layer can return a run id to
        the browser immediately and let the apply itself continue in the
        background, rather than holding a request open for minutes.
        """
        async with self.db.session() as session:
            # selectinload, not session.get: walking plan.items lazily would emit
            # IO outside the async greenlet and blow up at runtime.
            plan = await session.scalar(
                select(Plan).where(Plan.id == plan_id).options(selectinload(Plan.items))
            )
            if plan is None:
                raise ServiceError(f"plan {plan_id} does not exist")
            if plan.status not in (PlanStatus.PENDING, PlanStatus.FAILED):
                raise ServiceError(f"plan {plan_id} is {plan.status}, not applicable")

            expected = {
                f"{i.host_id}\x1f{i.bundle}\x1f{i.dest}": i.content_sha256 for i in plan.items
            }
            plan.status = PlanStatus.APPLYING

            run = Run(plan_id=plan_id, triggered_by=triggered_by)
            session.add(run)
            await session.flush()
            run_id = run.id

        return run_id, expected

    async def execute_apply(
        self,
        plan_id: int,
        run_id: int,
        expected: dict[str, str],
        *,
        root: Path | None = None,
        on_log: LogObserver | None = None,
    ) -> ApplyOutcome:
        """Re-render, verify against the approved plan, then apply.

        The stored plan is never applied directly. It supplies only the expected
        hashes; the content that reaches a host is rendered fresh here.
        """

        async def log_sink(level: LogLevel, host_id: str | None, message: str) -> None:
            async with self.db.session() as session:
                session.add(RunLog(run_id=run_id, level=level, host_id=host_id, message=message))
            if on_log is not None:
                on_log(run_id, level, host_id, message)

        try:
            fresh = await self.compute_plan(root)
            applier = Applier(
                self._connector_by_id(fresh, self.load(root)),
                backup_retain=self.settings.backup_retain,
                log_sink=log_sink,
                managed_sink=self._record_managed,
            )
            outcome = await applier.apply(fresh, expected=expected)
        except Exception as exc:
            await self._finish_run(run_id, plan_id, None, str(exc))
            raise ServiceError(str(exc)) from None

        for orphan in fresh.orphans:
            if orphan.will_delete:
                await self._forget_managed(orphan.host_id, orphan.bundle, orphan.dest)

        await self._finish_run(run_id, plan_id, outcome, None)
        return outcome

    async def apply_plan(
        self,
        plan_id: int,
        *,
        triggered_by: str = "cli",
        root: Path | None = None,
        on_log: LogObserver | None = None,
    ) -> tuple[int, ApplyOutcome]:
        """prepare + execute, for callers that can wait (the CLI)."""
        run_id, expected = await self.prepare_apply(plan_id, triggered_by=triggered_by)
        outcome = await self.execute_apply(plan_id, run_id, expected, root=root, on_log=on_log)
        return run_id, outcome

    def _connector_by_id(
        self, result: PlanResult, inventory: Inventory
    ) -> Callable[[str], Awaitable[Connector]]:
        """Look hosts up in the inventory the plan was built from.

        Passing the inventory in rather than re-loading it matters: apply may be
        pointed at a specific checkout, and re-reading the default one here would
        connect to whatever that happens to contain.
        """
        planned = {h.host_id for h in result.hosts}

        async def factory(host_id: str) -> Connector:
            if host_id not in inventory.hosts or host_id not in planned:
                raise ServiceError(f"host {host_id} is not in the planned inventory")
            return await self._connector(inventory.hosts[host_id])

        return factory

    async def _finish_run(
        self,
        run_id: int,
        plan_id: int,
        outcome: ApplyOutcome | None,
        error: str | None,
    ) -> None:
        async with self.db.session() as session:
            run = await session.get(Run, run_id)
            plan = await session.get(Plan, plan_id)
            if run is None or plan is None:
                return

            run.finished_at = datetime.now(UTC)
            if outcome is None:
                run.status = RunStatus.FAILED
                plan.status = PlanStatus.FAILED
                plan.error = error
                session.add(
                    RunLog(run_id=run_id, level=LogLevel.ERROR, message=error or "apply failed")
                )
                return

            run.files_written = outcome.files_written
            run.actions_run = outcome.actions_run
            run.status = RunStatus.SUCCESS if outcome.ok else RunStatus.FAILED
            plan.status = PlanStatus.APPLIED if outcome.ok else PlanStatus.FAILED
            plan.error = "; ".join(outcome.failures) or None

    async def close(self) -> None:
        if self._provider is not None:
            await self._provider.close()


__all__ = ["ConfigbotService", "ServiceError", "fingerprint"]
