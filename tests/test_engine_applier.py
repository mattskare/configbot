from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from configbot.connectors.base import Connector, PathNotAllowedError
from configbot.db.models import LogLevel
from configbot.engine.applier import Applier, StalePlanError, assert_fresh, fingerprint
from configbot.engine.planner import PlannedOrphan, Planner, PlanResult
from configbot.render.engine import Renderer
from configbot.render.secrets import StaticProvider
from configbot.repo.loader import load_inventory
from configbot.repo.schema import HostSpec

from fakes import FakeConnector, FakeFile

Repo = Callable[[dict[str, str]], Path]

SENTINEL = "LIVE-SECRET-VALUE-8f3a2b"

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
    mode: "0640"
    owner: www-data
    group: www-data
actions:
  - name: reload
    run: systemctl reload web
    when_changed: ["*"]
"""


@pytest.fixture
def host() -> HostSpec:
    return HostSpec.model_validate(
        {"id": "h1", "address": "10.0.0.1", "allowed_paths": ["/opt/stacks"]}
    )


@pytest.fixture
def repo(make_repo: Repo) -> Path:
    return make_repo(
        {
            "inventory/hosts.yaml": HOSTS,
            "bundles/web/bundle.yaml": BUNDLE,
            "bundles/web/app.conf.j2": "server {{ host.id }}\n",
        }
    )


async def build_plan(
    root: Path, connector: FakeConnector, secrets: dict[str, str] | None = None
) -> PlanResult:
    inventory = load_inventory(root)
    renderer = Renderer(root, inventory, StaticProvider(secrets or {}))

    async def factory(_host: HostSpec) -> Connector:
        return connector

    return await Planner(inventory, renderer, factory).plan(commit_sha="a" * 40)


def make_applier(connector: FakeConnector, **kw: object) -> Applier:
    async def factory(_host_id: str) -> Connector:
        return connector

    return Applier(factory, **kw)  # type: ignore[arg-type]


class TestWriting:
    async def test_writes_pending_files_with_the_requested_metadata(
        self, repo: Path, host: HostSpec
    ) -> None:
        connector = FakeConnector(host=host)
        plan = await build_plan(repo, connector)

        outcome = await make_applier(connector).apply(plan)

        assert outcome.ok
        assert outcome.files_written == 1
        written = connector.files["/opt/stacks/web/app.conf"]
        assert written.content == b"server h1\n"
        assert written.mode == "0640"
        assert written.owner == "www-data"

    async def test_unchanged_files_are_not_rewritten(self, repo: Path, host: HostSpec) -> None:
        connector = FakeConnector(
            host=host,
            files={
                "/opt/stacks/web/app.conf": FakeFile(
                    b"server h1\n", mode="0640", owner="www-data", group="www-data"
                )
            },
        )
        plan = await build_plan(repo, connector)
        outcome = await make_applier(connector).apply(plan)

        assert outcome.files_written == 0
        assert outcome.actions_run == 0

    async def test_applying_twice_is_a_no_op_the_second_time(
        self, repo: Path, host: HostSpec
    ) -> None:
        """Idempotency: a reconcile loop must not restart services forever."""
        connector = FakeConnector(host=host)

        first = await make_applier(connector).apply(await build_plan(repo, connector))
        second = await make_applier(connector).apply(await build_plan(repo, connector))

        assert (first.files_written, first.actions_run) == (1, 1)
        assert (second.files_written, second.actions_run) == (0, 0)

    async def test_existing_file_is_backed_up_before_replacement(
        self, repo: Path, host: HostSpec
    ) -> None:
        connector = FakeConnector(
            host=host, files={"/opt/stacks/web/app.conf": FakeFile(b"the old content\n")}
        )
        plan = await build_plan(repo, connector)
        await make_applier(connector).apply(plan)

        backups = [p for p in connector.files if ".configbot-bak-" in p]
        assert len(backups) == 1
        assert connector.files[backups[0]].content == b"the old content\n"

    async def test_a_write_that_lands_wrong_is_caught_by_verification(
        self, repo: Path, host: HostSpec
    ) -> None:
        connector = FakeConnector(host=host, corrupt_writes_to={"/opt/stacks/web/app.conf"})
        plan = await build_plan(repo, connector)

        outcome = await make_applier(connector).apply(plan)

        assert not outcome.ok
        assert any("does not match after writing" in f for f in outcome.failures)
        assert outcome.files_written == 0


class TestActions:
    async def test_action_runs_after_a_successful_write(self, repo: Path, host: HostSpec) -> None:
        connector = FakeConnector(host=host)
        plan = await build_plan(repo, connector)

        outcome = await make_applier(connector).apply(plan)

        assert outcome.actions_run == 1
        assert "systemctl reload web" in connector.commands

    async def test_action_is_skipped_when_its_bundle_failed(
        self, repo: Path, host: HostSpec
    ) -> None:
        """Reloading a service against a config that failed to write is worse than not."""
        connector = FakeConnector(host=host, fail_writes_to={"/opt/stacks/web/app.conf"})
        plan = await build_plan(repo, connector)

        outcome = await make_applier(connector).apply(plan)

        assert not outcome.ok
        assert outcome.actions_run == 0
        assert "systemctl reload web" not in connector.commands

    async def test_a_failing_action_is_reported(self, repo: Path, host: HostSpec) -> None:
        connector = FakeConnector(host=host, fail_commands={"systemctl reload web"})
        plan = await build_plan(repo, connector)

        outcome = await make_applier(connector).apply(plan)

        assert not outcome.ok
        assert outcome.files_written == 1, "the file still landed"
        assert any("action 'reload'" in f for f in outcome.failures)


class TestFailureContainment:
    async def test_one_failed_file_stops_only_its_own_bundle(self, make_repo: Repo) -> None:
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/one/bundle.yaml": (
                    "name: one\nhost: h1\nfiles:\n  - src: f.j2\n    dest: /opt/stacks/one.conf\n"
                ),
                "bundles/one/f.j2": "one\n",
                "bundles/two/bundle.yaml": (
                    "name: two\nhost: h1\nfiles:\n  - src: f.j2\n    dest: /opt/stacks/two.conf\n"
                ),
                "bundles/two/f.j2": "two\n",
            }
        )
        inventory = load_inventory(root)
        connector = FakeConnector(
            host=inventory.hosts["h1"], fail_writes_to={"/opt/stacks/one.conf"}
        )
        plan = await build_plan(root, connector)

        outcome = await make_applier(connector).apply(plan)

        assert not outcome.ok
        assert "/opt/stacks/two.conf" in connector.files, "unrelated bundle still applied"
        assert outcome.files_written == 1

    async def test_unreachable_host_is_a_failure_not_a_crash(
        self, repo: Path, host: HostSpec
    ) -> None:
        connector = FakeConnector(host=host)
        plan = await build_plan(repo, connector)
        plan.hosts[0].error = "connection refused"

        outcome = await make_applier(connector).apply(plan)

        assert not outcome.ok
        assert any("connection refused" in f for f in outcome.failures)


class TestStalePlanDetection:
    def test_identical_fingerprints_pass(self) -> None:
        assert_fresh({"a": "1"}, {"a": "1"})

    def test_changed_content_is_rejected(self) -> None:
        with pytest.raises(StalePlanError, match="changed content"):
            assert_fresh({"a": "1"}, {"a": "2"})

    def test_added_file_is_rejected(self) -> None:
        with pytest.raises(StalePlanError, match="added"):
            assert_fresh({"a": "1"}, {"a": "1", "b": "2"})

    def test_removed_file_is_rejected(self) -> None:
        with pytest.raises(StalePlanError, match="removed"):
            assert_fresh({"a": "1", "b": "2"}, {"a": "1"})

    async def test_a_rotated_secret_between_plan_and_apply_is_refused(
        self, make_repo: Repo, host: HostSpec
    ) -> None:
        """The approved diff must be the change that lands."""
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/web/bundle.yaml": (
                    "name: web\nhost: h1\nfiles:\n  - src: env.j2\n    dest: /opt/stacks/.env\n"
                ),
                "bundles/web/env.j2": 'TOKEN={{ secret("bws://p/t") }}\n',
            }
        )
        connector = FakeConnector(host=host)

        approved = fingerprint(await build_plan(root, connector, {"bws://p/t": "old"}))
        rerendered = await build_plan(root, connector, {"bws://p/t": "rotated"})

        with pytest.raises(StalePlanError):
            await make_applier(connector).apply(rerendered, expected=approved)

        assert connector.files == {}, "nothing was written"


class TestOrphans:
    async def test_orphans_are_left_alone_without_prune(self, repo: Path, host: HostSpec) -> None:
        connector = FakeConnector(host=host, files={"/opt/stacks/web/old.conf": FakeFile(b"x")})
        plan = await build_plan(repo, connector)
        plan.hosts[0].orphans.append(
            PlannedOrphan(
                host_id="h1", bundle="web", dest="/opt/stacks/web/old.conf", will_delete=False
            )
        )

        outcome = await make_applier(connector).apply(plan)

        assert outcome.files_deleted == 0
        assert "/opt/stacks/web/old.conf" in connector.files

    async def test_orphans_are_deleted_when_prune_is_set(self, repo: Path, host: HostSpec) -> None:
        connector = FakeConnector(host=host, files={"/opt/stacks/web/old.conf": FakeFile(b"x")})
        plan = await build_plan(repo, connector)
        plan.hosts[0].orphans.append(
            PlannedOrphan(
                host_id="h1", bundle="web", dest="/opt/stacks/web/old.conf", will_delete=True
            )
        )

        outcome = await make_applier(connector).apply(plan)

        assert outcome.files_deleted == 1
        assert "/opt/stacks/web/old.conf" not in connector.files


class TestPathAllowlistIsEnforcedAtWriteTime:
    async def test_connector_refuses_a_path_outside_the_allowlist(self, host: HostSpec) -> None:
        """Last line of defence, independent of the loader's plan-time check."""
        connector = FakeConnector(host=host)
        with pytest.raises(PathNotAllowedError, match="outside allowed_paths"):
            await connector.write_atomic("/etc/shadow", b"pwned")

    async def test_delete_is_guarded_too(self, host: HostSpec) -> None:
        connector = FakeConnector(host=host)
        with pytest.raises(PathNotAllowedError):
            await connector.delete("/etc/passwd")


class TestLogging:
    async def test_logs_are_emitted_and_carry_no_secret_values(
        self, make_repo: Repo, host: HostSpec
    ) -> None:
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/web/bundle.yaml": (
                    "name: web\nhost: h1\nfiles:\n"
                    "  - src: env.j2\n    dest: /opt/stacks/.env\n    mode: '0600'\n"
                    "actions:\n  - name: restart\n    run: docker compose up -d\n"
                ),
                "bundles/web/env.j2": 'TOKEN={{ secret("bws://p/t") }}\n',
            }
        )
        connector = FakeConnector(host=host)
        plan = await build_plan(root, connector, {"bws://p/t": SENTINEL})

        captured: list[tuple[LogLevel, str | None, str]] = []

        async def sink(level: LogLevel, host_id: str | None, message: str) -> None:
            captured.append((level, host_id, message))

        outcome = await make_applier(connector, log_sink=sink).apply(plan)

        assert outcome.ok
        assert any("/opt/stacks/.env" in m for _, _, m in captured)
        assert all(SENTINEL not in m for _, _, m in captured), "run logs are persisted"
        assert connector.files["/opt/stacks/.env"].content == f"TOKEN={SENTINEL}\n".encode()

    async def test_managed_files_are_recorded_after_a_successful_write(
        self, repo: Path, host: HostSpec
    ) -> None:
        connector = FakeConnector(host=host)
        plan = await build_plan(repo, connector)
        recorded: list[tuple[str, str, str, str]] = []

        async def managed(host_id: str, bundle: str, dest: str, sha: str) -> None:
            recorded.append((host_id, bundle, dest, sha))

        await make_applier(connector, managed_sink=managed).apply(plan)

        assert [(h, b, d) for h, b, d, _ in recorded] == [("h1", "web", "/opt/stacks/web/app.conf")]
