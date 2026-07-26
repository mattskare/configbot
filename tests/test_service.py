"""Covers the plan -> store -> apply path through the database."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from sqlalchemy import select

from configbot.config import Settings
from configbot.connectors.base import Connector
from configbot.db.models import (
    ManagedFile,
    Plan,
    PlanItem,
    PlanStatus,
    Run,
    RunLog,
    RunStatus,
)
from configbot.db.session import Database
from configbot.repo.schema import HostSpec
from configbot.service import ConfigbotService, ServiceError

from fakes import FakeConnector

Repo = Callable[[dict[str, str]], Path]

SENTINEL = "SERVICE-SECRET-c7d1e2"

HOSTS = """
hosts:
  - id: h1
    address: 10.0.0.1
    allowed_paths: [/opt/stacks]
"""

BUNDLE = """
name: web
host: h1
files:
  - src: app.conf.j2
    dest: /opt/stacks/web/app.conf
  - src: env.j2
    dest: /opt/stacks/web/.env
    mode: "0600"
actions:
  - name: reload
    run: systemctl reload web
"""


class StubService(ConfigbotService):
    """ConfigbotService with the transport swapped for an in-memory host."""

    def __init__(self, settings: Settings, db: Database, connector: FakeConnector) -> None:
        from configbot.render.secrets import StaticProvider

        super().__init__(settings, db, provider=StaticProvider({"bws://p/token": SENTINEL}))
        self.connector = connector

    async def _connector(self, host: HostSpec) -> Connector:
        return self.connector


@pytest.fixture
def repo(make_repo: Repo) -> Path:
    return make_repo(
        {
            "inventory/hosts.yaml": HOSTS,
            "bundles/web/bundle.yaml": BUNDLE,
            "bundles/web/app.conf.j2": "server {{ host.id }}\n",
            "bundles/web/env.j2": 'TOKEN={{ secret("bws://p/token") }}\n',
        }
    )


@pytest.fixture
def connector() -> FakeConnector:
    host = HostSpec.model_validate(
        {"id": "h1", "address": "10.0.0.1", "allowed_paths": ["/opt/stacks"]}
    )
    return FakeConnector(host=host)


@pytest.fixture
def service(_isolated_settings: Settings, db: Database, connector: FakeConnector) -> StubService:
    return StubService(_isolated_settings, db, connector)


class TestPlanPersistence:
    async def test_plan_is_stored_with_a_row_per_file(
        self, service: StubService, repo: Path, db: Database
    ) -> None:
        plan_id, result = await service.plan_and_store(repo)

        async with db.session() as session:
            plan = await session.get(Plan, plan_id)
            items = (await session.scalars(select(PlanItem))).all()

        assert plan is not None
        assert plan.status == PlanStatus.PENDING
        assert plan.creates == 2
        assert {i.dest for i in items} == {
            "/opt/stacks/web/app.conf",
            "/opt/stacks/web/.env",
        }
        assert result.has_changes

    async def test_secret_content_is_never_persisted(
        self, service: StubService, repo: Path, db: Database
    ) -> None:
        """The whole point of the two-pass render, checked at the storage layer."""
        await service.plan_and_store(repo)

        async with db.session() as session:
            items = (await session.scalars(select(PlanItem))).all()

        env = next(i for i in items if i.dest.endswith(".env"))
        assert env.contains_secrets
        assert env.redacted_content is None
        assert env.redacted_diff is not None
        assert SENTINEL not in (env.redacted_diff or "")
        assert SENTINEL not in (env.redacted_content or "")

        plain = next(i for i in items if i.dest.endswith("app.conf"))
        assert plain.redacted_content == "server h1\n", "non-secret content is kept for the UI"

    async def test_a_new_plan_supersedes_the_previous_pending_one(
        self, service: StubService, repo: Path, db: Database
    ) -> None:
        first, _ = await service.plan_and_store(repo)
        second, _ = await service.plan_and_store(repo)

        async with db.session() as session:
            assert (await session.get(Plan, first)).status == PlanStatus.SUPERSEDED
            assert (await session.get(Plan, second)).status == PlanStatus.PENDING

    async def test_pending_plan_returns_the_latest(self, service: StubService, repo: Path) -> None:
        await service.plan_and_store(repo)
        _, _ = await service.plan_and_store(repo)

        pending = await service.pending_plan()
        assert pending is not None
        assert pending.status == PlanStatus.PENDING


class TestApply:
    async def test_apply_writes_files_and_records_the_run(
        self, service: StubService, repo: Path, connector: FakeConnector, db: Database
    ) -> None:
        plan_id, _ = await service.plan_and_store(repo)

        run_id, outcome = await service.apply_plan(plan_id, root=repo)

        assert outcome.ok, outcome.failures
        assert outcome.files_written == 2
        assert connector.files["/opt/stacks/web/.env"].content == f"TOKEN={SENTINEL}\n".encode()

        async with db.session() as session:
            plan = await session.get(Plan, plan_id)
            logs = (await session.scalars(select(RunLog).where(RunLog.run_id == run_id))).all()

        assert plan is not None
        assert plan.status == PlanStatus.APPLIED
        assert logs
        assert all(SENTINEL not in log.message for log in logs), "run logs are persisted"

    async def test_managed_files_are_recorded(
        self, service: StubService, repo: Path, db: Database
    ) -> None:
        plan_id, _ = await service.plan_and_store(repo)
        await service.apply_plan(plan_id, root=repo)

        async with db.session() as session:
            managed = (await session.scalars(select(ManagedFile))).all()

        assert {m.dest for m in managed} == {
            "/opt/stacks/web/app.conf",
            "/opt/stacks/web/.env",
        }

    async def test_orphan_appears_once_a_file_leaves_the_repo(
        self, service: StubService, repo: Path, make_repo: Repo
    ) -> None:
        plan_id, _ = await service.plan_and_store(repo)
        await service.apply_plan(plan_id, root=repo)

        # Drop the .env file from the bundle.
        (repo / "bundles" / "web" / "bundle.yaml").write_text(
            "name: web\nhost: h1\nfiles:\n"
            "  - src: app.conf.j2\n    dest: /opt/stacks/web/app.conf\n",
            encoding="utf-8",
        )

        result = await service.compute_plan(repo)

        assert [(o.dest, o.will_delete) for o in result.orphans] == [
            ("/opt/stacks/web/.env", False)
        ]

    async def test_applying_an_already_applied_plan_is_refused(
        self, service: StubService, repo: Path
    ) -> None:
        plan_id, _ = await service.plan_and_store(repo)
        await service.apply_plan(plan_id, root=repo)

        with pytest.raises(ServiceError, match="not applicable"):
            await service.apply_plan(plan_id, root=repo)

    async def test_applying_a_missing_plan_is_refused(self, service: StubService) -> None:
        with pytest.raises(ServiceError, match="does not exist"):
            await service.apply_plan(9999)

    async def test_a_plan_made_stale_by_a_repo_edit_is_refused(
        self, service: StubService, repo: Path, connector: FakeConnector, db: Database
    ) -> None:
        """The diff that was approved must be the change that lands."""
        plan_id, _ = await service.plan_and_store(repo)

        (repo / "bundles" / "web" / "app.conf.j2").write_text(
            "server {{ host.id }}\nEVIL=1\n", encoding="utf-8"
        )

        with pytest.raises(ServiceError, match="out of date"):
            await service.apply_plan(plan_id, root=repo)

        assert connector.files == {}, "nothing was written"

        async with db.session() as session:
            plan = await session.get(Plan, plan_id)
        assert plan is not None
        assert plan.status == PlanStatus.FAILED

    async def test_a_failing_apply_marks_the_run_failed(
        self, service: StubService, repo: Path, connector: FakeConnector, db: Database
    ) -> None:
        connector.fail_writes_to = {"/opt/stacks/web/app.conf"}
        plan_id, _ = await service.plan_and_store(repo)

        run_id, outcome = await service.apply_plan(plan_id, root=repo)

        assert not outcome.ok

        async with db.session() as session:
            plan = await session.get(Plan, plan_id)
            run = await session.get(Run, run_id)

        assert plan is not None
        assert plan.status == PlanStatus.FAILED
        assert plan.error
        assert run is not None
        assert run.status == RunStatus.FAILED
        assert run.finished_at is not None


class TestHostState:
    async def test_unreachable_host_is_recorded(
        self, service: StubService, repo: Path, connector: FakeConnector, db: Database
    ) -> None:
        connector.connect_error = "connection refused"
        await service.plan_and_store(repo)

        from configbot.db.models import HostState

        async with db.session() as session:
            state = await session.get(HostState, "h1")

        assert state is not None
        assert not state.reachable
        assert state.error is not None
        assert "connection refused" in state.error

    async def test_reachable_host_clears_the_error(
        self, service: StubService, repo: Path, connector: FakeConnector, db: Database
    ) -> None:
        from configbot.db.models import HostState

        connector.connect_error = "down"
        await service.plan_and_store(repo)
        connector.connect_error = None
        await service.plan_and_store(repo)

        async with db.session() as session:
            state = await session.get(HostState, "h1")

        assert state is not None
        assert state.reachable
        assert state.error is None


class TestIdempotency:
    async def test_second_apply_writes_nothing(
        self, service: StubService, repo: Path, connector: FakeConnector
    ) -> None:
        first_id, _ = await service.plan_and_store(repo)
        await service.apply_plan(first_id, root=repo)
        connector.commands.clear()

        second_id, result = await service.plan_and_store(repo)

        assert not result.has_changes
        _, outcome = await service.apply_plan(second_id, root=repo)
        assert outcome.files_written == 0
        assert outcome.actions_run == 0
