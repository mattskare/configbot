from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from configbot.connectors.base import Connector
from configbot.db.models import ChangeKind
from configbot.engine.differ import SUPPRESSED_NOTICE
from configbot.engine.planner import Planner
from configbot.render.engine import Renderer
from configbot.render.secrets import StaticProvider
from configbot.repo.loader import load_inventory
from configbot.repo.schema import HostSpec

from fakes import FakeConnector, FakeFile

Repo = Callable[[dict[str, str]], Path]

HOSTS = """
hosts:
  - id: h1
    address: 10.0.0.1
    allowed_paths: [/opt/stacks]
    tags: [prod]
"""

BUNDLE = """
name: web
host: h1
files:
  - src: app.conf.j2
    dest: /opt/stacks/web/app.conf
    mode: "0644"
actions:
  - name: reload
    run: systemctl reload web
    when_changed: ["*"]
"""


def make_planner(
    root: Path,
    connector: FakeConnector,
    *,
    secrets: dict[str, str] | None = None,
    managed: dict[tuple[str, str], set[str]] | None = None,
) -> Planner:
    inventory = load_inventory(root)
    renderer = Renderer(root, inventory, StaticProvider(secrets or {}))

    async def factory(_host: HostSpec) -> Connector:
        return connector

    lookup = (managed or {}).get
    return Planner(
        inventory,
        renderer,
        factory,
        managed_lookup=lambda h, b: lookup((h, b)) or set(),
    )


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
            "bundles/web/app.conf.j2": "server {{ host.id }}\nport 8080\n",
        }
    )


class TestChangeDetection:
    async def test_absent_file_is_a_create(self, repo: Path, host: HostSpec) -> None:
        connector = FakeConnector(host=host)
        result = await make_planner(repo, connector).plan()

        assert [f.change for f in result.files] == [ChangeKind.CREATE]
        assert result.has_changes
        assert "+server h1" in result.files[0].diff

    async def test_matching_file_is_nochange(self, repo: Path, host: HostSpec) -> None:
        connector = FakeConnector(
            host=host,
            files={"/opt/stacks/web/app.conf": FakeFile(b"server h1\nport 8080\n")},
        )
        result = await make_planner(repo, connector).plan()

        assert [f.change for f in result.files] == [ChangeKind.NOCHANGE]
        assert not result.has_changes

    async def test_differing_content_is_an_update_with_a_diff(
        self, repo: Path, host: HostSpec
    ) -> None:
        connector = FakeConnector(
            host=host,
            files={"/opt/stacks/web/app.conf": FakeFile(b"server h1\nport 9999\n")},
        )
        result = await make_planner(repo, connector).plan()

        planned = result.files[0]
        assert planned.change == ChangeKind.UPDATE
        assert "-port 9999" in planned.diff
        assert "+port 8080" in planned.diff

    async def test_mode_drift_alone_is_an_update(self, repo: Path, host: HostSpec) -> None:
        """A permissions-only change must not look like 'nothing to do'."""
        connector = FakeConnector(
            host=host,
            files={"/opt/stacks/web/app.conf": FakeFile(b"server h1\nport 8080\n", mode="0777")},
        )
        result = await make_planner(repo, connector).plan()

        planned = result.files[0]
        assert planned.change == ChangeKind.UPDATE
        assert planned.notes == ["mode 0777 → 0644"]
        assert planned.diff == "", "content is identical, so there is no content diff"

    async def test_equivalent_modes_are_not_drift(self, repo: Path, host: HostSpec) -> None:
        connector = FakeConnector(
            host=host,
            files={"/opt/stacks/web/app.conf": FakeFile(b"server h1\nport 8080\n", mode="644")},
        )
        result = await make_planner(repo, connector).plan()
        assert result.files[0].change == ChangeKind.NOCHANGE


class TestSecretHandling:
    @pytest.fixture
    def secret_repo(self, make_repo: Repo) -> Path:
        return make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/web/bundle.yaml": (
                    "name: web\nhost: h1\nfiles:\n"
                    "  - src: env.j2\n    dest: /opt/stacks/web/.env\n    mode: '0600'\n"
                ),
                "bundles/web/env.j2": 'TOKEN={{ secret("bws://p/token") }}\n',
            }
        )

    async def test_diff_is_suppressed_for_secret_bearing_files(
        self, secret_repo: Path, host: HostSpec
    ) -> None:
        connector = FakeConnector(
            host=host, files={"/opt/stacks/web/.env": FakeFile(b"TOKEN=old-live-secret\n")}
        )
        planner = make_planner(secret_repo, connector, secrets={"bws://p/token": "new-secret"})
        result = await planner.plan()

        planned = result.files[0]
        assert planned.change == ChangeKind.UPDATE
        assert planned.diff == SUPPRESSED_NOTICE
        assert "old-live-secret" not in planned.diff
        assert "new-secret" not in planned.diff

    async def test_remote_body_is_never_fetched_for_secret_files(
        self, secret_repo: Path, host: HostSpec
    ) -> None:
        """Reading it would pull the live secret into memory for no benefit."""

        class Tripwire(FakeConnector):
            async def read_text(self, path: str) -> str:
                raise AssertionError(f"planner must not read {path}")

        connector = Tripwire(host=host, files={"/opt/stacks/web/.env": FakeFile(b"TOKEN=live\n")})
        planner = make_planner(secret_repo, connector, secrets={"bws://p/token": "new"})
        await planner.plan()

    async def test_a_missing_secret_fails_the_whole_plan(
        self, secret_repo: Path, host: HostSpec
    ) -> None:
        """A partial plan would apply an incomplete configuration."""
        planner = make_planner(secret_repo, FakeConnector(host=host), secrets={})
        result = await planner.plan()

        assert not result.ok
        assert result.hosts == []
        assert any("secret resolution failed" in e for e in result.errors)


class TestActions:
    async def test_action_fires_when_a_watched_file_changes(
        self, repo: Path, host: HostSpec
    ) -> None:
        result = await make_planner(repo, FakeConnector(host=host)).plan()
        assert [a.will_run for a in result.actions] == [True]

    async def test_action_is_reported_but_not_run_when_nothing_changed(
        self, repo: Path, host: HostSpec
    ) -> None:
        """Shown greyed out rather than hidden, so the plan stays legible."""
        connector = FakeConnector(
            host=host,
            files={"/opt/stacks/web/app.conf": FakeFile(b"server h1\nport 8080\n")},
        )
        result = await make_planner(repo, connector).plan()

        assert len(result.actions) == 1
        assert result.actions[0].will_run is False

    async def test_glob_scoped_action_ignores_unrelated_changes(
        self, make_repo: Repo, host: HostSpec
    ) -> None:
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/web/bundle.yaml": (
                    "name: web\nhost: h1\nfiles:\n"
                    "  - src: a.j2\n    dest: /opt/stacks/web/a.conf\n"
                    "  - src: b.j2\n    dest: /opt/stacks/web/b.conf\n"
                    "actions:\n"
                    "  - name: reload-b\n    run: reload b\n    when_changed: ['*/b.conf']\n"
                ),
                "bundles/web/a.j2": "a-new\n",
                "bundles/web/b.j2": "b\n",
            }
        )
        connector = FakeConnector(
            host=host,
            files={
                "/opt/stacks/web/a.conf": FakeFile(b"a-old\n"),
                "/opt/stacks/web/b.conf": FakeFile(b"b\n"),
            },
        )
        result = await make_planner(root, connector).plan()

        assert result.actions[0].will_run is False, "only a.conf changed, action watches b.conf"


class TestOrphans:
    async def test_file_that_left_the_repo_is_reported_not_deleted(
        self, repo: Path, host: HostSpec
    ) -> None:
        connector = FakeConnector(host=host)
        planner = make_planner(
            repo,
            connector,
            managed={("h1", "web"): {"/opt/stacks/web/app.conf", "/opt/stacks/web/gone.conf"}},
        )
        result = await planner.plan()

        assert [(o.dest, o.will_delete) for o in result.orphans] == [
            ("/opt/stacks/web/gone.conf", False)
        ]

    async def test_prune_marks_orphans_for_deletion(self, make_repo: Repo, host: HostSpec) -> None:
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/web/bundle.yaml": BUNDLE.replace("host: h1", "host: h1\nprune: true"),
                "bundles/web/app.conf.j2": "server {{ host.id }}\nport 8080\n",
            }
        )
        planner = make_planner(
            root,
            FakeConnector(host=host),
            managed={("h1", "web"): {"/opt/stacks/web/gone.conf"}},
        )
        result = await planner.plan()

        assert [(o.dest, o.will_delete) for o in result.orphans] == [
            ("/opt/stacks/web/gone.conf", True)
        ]


class TestUnreachableHosts:
    async def test_connection_failure_is_recorded_per_host(
        self, repo: Path, host: HostSpec
    ) -> None:
        connector = FakeConnector(host=host, connect_error="connection refused")
        result = await make_planner(repo, connector).plan()

        assert not result.ok
        assert result.hosts[0].error is not None
        assert "connection refused" in result.hosts[0].error
        assert result.files == []

    async def test_one_unreachable_host_does_not_hide_the_others(self, make_repo: Repo) -> None:
        """A broken host must not leave the rest of the estate unplanned."""
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS
                + "  - id: h2\n    address: 10.0.0.2\n    allowed_paths: [/opt/stacks]\n",
                "bundles/web/bundle.yaml": (
                    "name: web\nhosts: [h1, h2]\nfiles:\n"
                    "  - src: a.j2\n    dest: /opt/stacks/a.conf\n"
                ),
                "bundles/web/a.j2": "hello\n",
            }
        )
        inventory = load_inventory(root)
        renderer = Renderer(root, inventory, StaticProvider())

        connectors = {
            "h1": FakeConnector(host=inventory.hosts["h1"], connect_error="down"),
            "h2": FakeConnector(host=inventory.hosts["h2"]),
        }

        async def factory(host: HostSpec) -> Connector:
            return connectors[host.id]

        result = await Planner(inventory, renderer, factory).plan()

        # The host id is stripped here and re-added by whatever displays it, so
        # errors never read "h1: h1: down".
        assert result.hosts[0].error == "down"
        assert result.hosts[1].reachable
        assert [f.host_id for f in result.files] == ["h2"]


class TestPlanIsReadOnly:
    async def test_planning_never_writes_to_a_host(self, repo: Path, host: HostSpec) -> None:
        connector = FakeConnector(host=host)
        before = dict(connector.files)

        await make_planner(repo, connector).plan()

        assert connector.files == before
        assert not any(c.startswith(("rm ", "cp ", "mv ", "chown ")) for c in connector.commands)
