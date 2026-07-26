"""Compute what would change, without changing anything.

A plan is read-only against every host: it stats managed paths, reads the ones it
needs for a diff, and touches nothing. Applying is a separate, explicit step.

The real render's SHA-256 is what decides create/update/nochange. The redacted
render is only ever used to build the diff that gets stored and displayed.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from fnmatch import fnmatch

from configbot.connectors.base import Connector, ConnectorError, RemoteStat
from configbot.db.models import ChangeKind
from configbot.engine.differ import build_diff, summarise_metadata
from configbot.render.engine import RenderedBundle, RenderedFile, Renderer
from configbot.render.secrets import SecretError
from configbot.repo.schema import ActionSpec, HostSpec, Inventory

log = logging.getLogger(__name__)

ConnectorFactory = Callable[[HostSpec], Awaitable[Connector]]
ManagedLookup = Callable[[str, str], set[str]]
"""(host_id, bundle) -> the dest paths configbot has previously written there."""


@dataclass
class PlannedFile:
    host_id: str
    bundle: str
    rendered: RenderedFile = field(repr=False)
    change: ChangeKind
    remote: RemoteStat | None
    diff: str = ""
    notes: list[str] = field(default_factory=list)

    @property
    def dest(self) -> str:
        return self.rendered.dest

    @property
    def changed(self) -> bool:
        return self.change in (ChangeKind.CREATE, ChangeKind.UPDATE)


@dataclass
class PlannedAction:
    host_id: str
    bundle: str
    name: str
    command: str
    timeout: int
    will_run: bool


@dataclass
class PlannedOrphan:
    host_id: str
    bundle: str
    dest: str
    will_delete: bool


@dataclass
class HostPlan:
    host_id: str
    files: list[PlannedFile] = field(default_factory=list)
    actions: list[PlannedAction] = field(default_factory=list)
    orphans: list[PlannedOrphan] = field(default_factory=list)
    error: str | None = None

    @property
    def reachable(self) -> bool:
        return self.error is None


@dataclass
class PlanResult:
    commit_sha: str
    commit_subject: str
    hosts: list[HostPlan] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def files(self) -> list[PlannedFile]:
        return [f for h in self.hosts for f in h.files]

    @property
    def actions(self) -> list[PlannedAction]:
        return [a for h in self.hosts for a in h.actions]

    @property
    def orphans(self) -> list[PlannedOrphan]:
        return [o for h in self.hosts for o in h.orphans]

    def count(self, kind: ChangeKind) -> int:
        return sum(1 for f in self.files if f.change == kind)

    @property
    def count_creates(self) -> int:
        return self.count(ChangeKind.CREATE)

    @property
    def count_updates(self) -> int:
        return self.count(ChangeKind.UPDATE)

    @property
    def count_unchanged(self) -> int:
        return self.count(ChangeKind.NOCHANGE)

    @property
    def has_changes(self) -> bool:
        return any(f.changed for f in self.files) or any(o.will_delete for o in self.orphans)

    @property
    def ok(self) -> bool:
        return not self.errors and all(h.reachable for h in self.hosts)


class Planner:
    def __init__(
        self,
        inventory: Inventory,
        renderer: Renderer,
        connector_factory: ConnectorFactory,
        managed_lookup: ManagedLookup | None = None,
    ) -> None:
        self.inventory = inventory
        self.renderer = renderer
        self.connector_factory = connector_factory
        self.managed_lookup = managed_lookup or (lambda _h, _b: set())

    async def plan(self, *, commit_sha: str = "", commit_subject: str = "") -> PlanResult:
        result = PlanResult(commit_sha=commit_sha, commit_subject=commit_subject)

        by_host: dict[str, list[RenderedBundle]] = {}
        try:
            for bundle in await self.renderer.render_all():
                by_host.setdefault(bundle.target.host.id, []).append(bundle)
        except SecretError as exc:
            # Fail the whole plan: a partial plan built with some secrets missing
            # would apply an incomplete configuration.
            result.errors.append(f"secret resolution failed: {exc}")
            return result
        except Exception as exc:
            result.errors.append(f"render failed: {exc}")
            return result

        for host_id, bundles in sorted(by_host.items()):
            host = self.inventory.hosts[host_id]
            result.hosts.append(await self._plan_host(host, bundles))

        return result

    async def _plan_host(self, host: HostSpec, bundles: list[RenderedBundle]) -> HostPlan:
        plan = HostPlan(host_id=host.id)

        try:
            connector = await self.connector_factory(host)
        except (ConnectorError, SecretError) as exc:
            plan.error = _strip_host_prefix(str(exc), host.id)
            return plan

        try:
            async with connector:
                await self._plan_host_connected(connector, plan, bundles)
        except ConnectorError as exc:
            plan.error = _strip_host_prefix(str(exc), host.id)
            plan.files.clear()
            plan.actions.clear()
            plan.orphans.clear()

        return plan

    async def _plan_host_connected(
        self,
        connector: Connector,
        plan: HostPlan,
        bundles: list[RenderedBundle],
    ) -> None:
        all_dests = [f.dest for b in bundles for f in b.files]
        remote = await connector.stat_many(all_dests)

        for bundle in bundles:
            name = bundle.target.bundle.name
            changed_dests: list[str] = []

            for file in bundle.files:
                planned = await self._plan_file(connector, plan.host_id, name, file, remote)
                plan.files.append(planned)
                if planned.changed:
                    changed_dests.append(planned.dest)

            plan.orphans.extend(
                self._plan_orphans(plan.host_id, bundle, {f.dest for f in bundle.files})
            )

            for action in bundle.target.bundle.actions:
                plan.actions.append(
                    PlannedAction(
                        host_id=plan.host_id,
                        bundle=name,
                        name=action.name,
                        command=action.run,
                        timeout=action.timeout,
                        will_run=_action_triggers(action, changed_dests),
                    )
                )

    async def _plan_file(
        self,
        connector: Connector,
        host_id: str,
        bundle: str,
        file: RenderedFile,
        remote: dict[str, RemoteStat],
    ) -> PlannedFile:
        stat = remote.get(file.dest) or RemoteStat.absent(file.dest)
        spec = file.spec

        if not stat.exists:
            return PlannedFile(
                host_id=host_id,
                bundle=bundle,
                rendered=file,
                change=ChangeKind.CREATE,
                remote=None,
                diff=build_diff(
                    dest=file.dest,
                    remote_text=None,
                    redacted=file.redacted,
                    contains_secrets=file.has_secrets,
                ),
            )

        notes = summarise_metadata(
            remote_mode=stat.mode,
            remote_owner=stat.owner,
            remote_group=stat.group,
            want_mode=spec.mode,
            want_owner=spec.owner,
            want_group=spec.group,
        )
        content_matches = stat.sha256 == file.sha256

        if content_matches and not notes:
            return PlannedFile(
                host_id=host_id,
                bundle=bundle,
                rendered=file,
                change=ChangeKind.NOCHANGE,
                remote=stat,
            )

        # Only fetch the remote body when it can legitimately be shown. For a
        # secret-bearing file the remote side is the real thing, so it never
        # enters a stored diff.
        remote_text: str | None = None
        if not content_matches and not file.has_secrets:
            try:
                remote_text = await connector.read_text(file.dest)
            except ConnectorError as exc:
                log.debug("%s: cannot read %s for diff: %s", host_id, file.dest, exc)

        return PlannedFile(
            host_id=host_id,
            bundle=bundle,
            rendered=file,
            change=ChangeKind.UPDATE,
            remote=stat,
            diff=(
                build_diff(
                    dest=file.dest,
                    remote_text=remote_text,
                    redacted=file.redacted,
                    contains_secrets=file.has_secrets,
                )
                if not content_matches
                else ""
            ),
            notes=notes,
        )

    def _plan_orphans(
        self, host_id: str, bundle: RenderedBundle, current: set[str]
    ) -> list[PlannedOrphan]:
        name = bundle.target.bundle.name
        previously = self.managed_lookup(host_id, name)
        prune = bundle.target.bundle.prune

        return [
            PlannedOrphan(host_id=host_id, bundle=name, dest=dest, will_delete=prune)
            for dest in sorted(previously - current)
        ]


def _strip_host_prefix(message: str, host_id: str) -> str:
    """Drop a leading "<host>: " so callers can add their own without doubling it.

    Connector errors are already self-identifying, but they get displayed under a
    host heading, which produced "linuxbox1: linuxbox1: ssh_key missing".
    """
    prefix = f"{host_id}: "
    return message[len(prefix) :] if message.startswith(prefix) else message


def _action_triggers(action: ActionSpec, changed_dests: list[str]) -> bool:
    """Does this action fire, given what changed in its bundle?"""
    if not changed_dests:
        return False
    return any(
        pattern == "*" or fnmatch(dest, pattern)
        for pattern in action.when_changed
        for dest in changed_dests
    )
