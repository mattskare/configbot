"""Execute a plan against live hosts.

Apply never trusts stored content. It re-renders from the same commit, re-fetches
secrets, and compares each file's hash against the hash recorded when the plan was
made. If anything differs — a rotated secret, a new commit, a file edited on the
host — the apply is refused and the user is asked to re-plan. This is what makes
"the diff I approved is the change that landed" true rather than aspirational.

Failure is contained per bundle: a file that fails to write stops that bundle's
remaining files and its actions, but other bundles and other hosts still proceed.
Leaving half the estate unconfigured because one host is broken helps nobody.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from configbot.connectors.base import Connector, ConnectorError
from configbot.db.models import LogLevel
from configbot.engine.planner import HostPlan, PlannedAction, PlannedFile, PlanResult
from configbot.render.secrets import SecretError

log = logging.getLogger(__name__)

ConnectorFactory = Callable[[str], Awaitable[Connector]]
LogSink = Callable[[LogLevel, str | None, str], Awaitable[None]]
ManagedSink = Callable[[str, str, str, str], Awaitable[None]]
"""(host_id, bundle, dest, sha256) recorded after a successful write."""


class StalePlanError(Exception):
    """The world moved since the plan was computed; re-plan before applying."""


@dataclass
class ApplyOutcome:
    files_written: int = 0
    files_deleted: int = 0
    actions_run: int = 0
    failures: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.failures


def fingerprint(plan: PlanResult) -> dict[str, str]:
    """A content hash per managed file, used to detect a stale plan.

    Keyed by host/bundle/dest so that a file appearing or disappearing between
    plan and apply is caught, not just a changed body.
    """
    return {f"{f.host_id}\x1f{f.bundle}\x1f{f.dest}": f.rendered.sha256 for f in plan.files}


def assert_fresh(expected: dict[str, str], actual: dict[str, str]) -> None:
    """Raise unless a freshly computed plan matches the approved one exactly."""
    if expected == actual:
        return

    added = sorted(set(actual) - set(expected))
    removed = sorted(set(expected) - set(actual))
    modified = sorted(k for k in set(expected) & set(actual) if expected[k] != actual[k])

    details: list[str] = []
    if modified:
        details.append(f"{len(modified)} file(s) changed content since the plan")
    if added:
        details.append(f"{len(added)} file(s) added")
    if removed:
        details.append(f"{len(removed)} file(s) removed")

    raise StalePlanError(
        "the plan is out of date (" + "; ".join(details) + "); re-plan and review the new diff"
    )


class Applier:
    def __init__(
        self,
        connector_factory: ConnectorFactory,
        *,
        backup_retain: int = 5,
        log_sink: LogSink | None = None,
        managed_sink: ManagedSink | None = None,
    ) -> None:
        self.connector_factory = connector_factory
        self.backup_retain = backup_retain
        self._log_sink = log_sink
        self._managed_sink = managed_sink

    async def _log(self, level: LogLevel, host: str | None, message: str) -> None:
        log.log(
            {
                LogLevel.DEBUG: logging.DEBUG,
                LogLevel.INFO: logging.INFO,
                LogLevel.WARNING: logging.WARNING,
                LogLevel.ERROR: logging.ERROR,
            }[level],
            "%s%s",
            f"[{host}] " if host else "",
            message,
        )
        if self._log_sink is not None:
            await self._log_sink(level, host, message)

    async def apply(
        self,
        plan: PlanResult,
        *,
        expected: dict[str, str] | None = None,
    ) -> ApplyOutcome:
        if expected is not None:
            assert_fresh(expected, fingerprint(plan))

        outcome = ApplyOutcome()

        for host_plan in plan.hosts:
            if not host_plan.reachable:
                outcome.failures.append(f"{host_plan.host_id}: {host_plan.error}")
                await self._log(LogLevel.ERROR, host_plan.host_id, f"skipped: {host_plan.error}")
                continue
            await self._apply_host(host_plan, outcome)

        return outcome

    async def _apply_host(self, host_plan: HostPlan, outcome: ApplyOutcome) -> None:
        host_id = host_plan.host_id

        pending = [f for f in host_plan.files if f.changed]
        deletions = [o for o in host_plan.orphans if o.will_delete]
        actions = [a for a in host_plan.actions if a.will_run]

        if not pending and not deletions and not actions:
            await self._log(LogLevel.INFO, host_id, "already up to date")
            return

        try:
            connector = await self.connector_factory(host_id)
        except (ConnectorError, SecretError) as exc:
            outcome.failures.append(f"{host_id}: {exc}")
            await self._log(LogLevel.ERROR, host_id, str(exc))
            return

        try:
            async with connector:
                failed_bundles = await self._write_files(connector, pending, outcome)

                for orphan in deletions:
                    if orphan.bundle in failed_bundles:
                        continue
                    try:
                        await connector.delete(orphan.dest)
                        outcome.files_deleted += 1
                        await self._log(LogLevel.INFO, host_id, f"deleted orphan {orphan.dest}")
                    except ConnectorError as exc:
                        failed_bundles.add(orphan.bundle)
                        outcome.failures.append(f"{host_id}: {exc}")
                        await self._log(LogLevel.ERROR, host_id, str(exc))

                for action in actions:
                    if action.bundle in failed_bundles:
                        await self._log(
                            LogLevel.WARNING,
                            host_id,
                            f"skipping action {action.name!r} — "
                            f"bundle {action.bundle} did not apply cleanly",
                        )
                        continue
                    await self._run_action(connector, action, outcome)
        except ConnectorError as exc:
            outcome.failures.append(f"{host_id}: {exc}")
            await self._log(LogLevel.ERROR, host_id, str(exc))

    async def _write_files(
        self,
        connector: Connector,
        pending: list[PlannedFile],
        outcome: ApplyOutcome,
    ) -> set[str]:
        """Write every pending file, returning the bundles that had a failure."""
        host_id = connector.host_id
        failed: set[str] = set()

        for file in pending:
            if file.bundle in failed:
                await self._log(
                    LogLevel.WARNING,
                    host_id,
                    f"skipping {file.dest} — an earlier file in {file.bundle} failed",
                )
                continue

            spec = file.rendered.spec
            try:
                await connector.write_atomic(
                    file.dest,
                    file.rendered.real_bytes(),
                    mode=spec.mode,
                    owner=spec.owner,
                    group=spec.group,
                    backup_retain=self.backup_retain,
                )
                await self._verify(connector, file)
            except ConnectorError as exc:
                failed.add(file.bundle)
                outcome.failures.append(f"{host_id}: {exc}")
                await self._log(LogLevel.ERROR, host_id, str(exc))
                continue

            outcome.files_written += 1
            verb = "created" if file.change.value == "create" else "updated"
            await self._log(LogLevel.INFO, host_id, f"{verb} {file.dest} (mode {spec.mode})")

            if self._managed_sink is not None:
                await self._managed_sink(host_id, file.bundle, file.dest, file.rendered.sha256)

        return failed

    async def _verify(self, connector: Connector, file: PlannedFile) -> None:
        """Re-stat after writing and confirm the hash matches what we sent."""
        stat = (await connector.stat_many([file.dest])).get(file.dest)
        if stat is None or not stat.exists:
            raise ConnectorError(f"{file.dest} is missing immediately after being written")
        if stat.sha256 != file.rendered.sha256:
            raise ConnectorError(
                f"{file.dest} does not match after writing "
                f"(expected {file.rendered.sha256[:12]}, found {(stat.sha256 or '?')[:12]})"
            )

    async def _run_action(
        self,
        connector: Connector,
        action: PlannedAction,
        outcome: ApplyOutcome,
    ) -> None:
        host_id = connector.host_id
        name, command = action.name, action.command

        await self._log(LogLevel.INFO, host_id, f"running {name!r}: {command}")
        try:
            result = await connector.exec(command, timeout=action.timeout)
        except ConnectorError as exc:
            outcome.failures.append(f"{host_id}: action {name!r}: {exc}")
            await self._log(LogLevel.ERROR, host_id, f"action {name!r} failed: {exc}")
            return

        for line in (result.stdout or "").splitlines()[-20:]:
            await self._log(LogLevel.DEBUG, host_id, f"  {line}")

        if result.ok:
            outcome.actions_run += 1
            await self._log(LogLevel.INFO, host_id, f"action {name!r} succeeded")
        else:
            outcome.failures.append(f"{host_id}: action {name!r}: {result.summary()}")
            await self._log(LogLevel.ERROR, host_id, f"action {name!r} failed — {result.summary()}")
