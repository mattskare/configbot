"""End-to-end tests against a real sshd in a container.

These cover what the in-memory fake cannot: the batched stat script's shell
compatibility, SFTP atomic rename, the backup/prune shell, and a genuine
plan -> apply -> drift -> re-apply cycle.

Run with Docker available:

    pytest -m integration

Never point these at a real host.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Callable, Iterator
from pathlib import Path

import pytest

from configbot.connectors.base import ConnectorError, PathNotAllowedError
from configbot.connectors.ssh import SSHConnector
from configbot.db.models import ChangeKind
from configbot.engine.applier import Applier
from configbot.engine.planner import Planner
from configbot.render.engine import Renderer
from configbot.render.secrets import StaticProvider
from configbot.repo.loader import load_inventory
from configbot.repo.schema import HostSpec

from sshd import (
    CONTAINER_PREFIX,
    SshdContainer,
    _free_port,
    build_image,
    generate_keypair,
    requires_docker,
    start_container,
    stop_container,
    wait_for_ssh,
)

pytestmark = [pytest.mark.integration, requires_docker]

Repo = Callable[[dict[str, str]], Path]

SENTINEL = "INTEGRATION-SECRET-4f21a9"

HOSTS_TEMPLATE = """
hosts:
  - id: target
    address: 127.0.0.1
    port: {port}
    user: root
    ssh_key: {key}
    allowed_paths: [/opt/stacks]
"""

BUNDLE = """
name: web
host: target
files:
  - src: app.conf.j2
    dest: /opt/stacks/web/app.conf
    mode: "0640"
actions:
  - name: touch a marker
    run: touch /opt/stacks/web/.reloaded
    when_changed: ["*"]
"""


@pytest.fixture(scope="session")
def keypair(tmp_path_factory: pytest.TempPathFactory) -> Path:
    directory = tmp_path_factory.mktemp("sshkeys")
    key = generate_keypair(directory)
    build_image(directory)
    return key


@pytest.fixture
def container(keypair: Path) -> Iterator[SshdContainer]:
    name = f"{CONTAINER_PREFIX}{uuid.uuid4().hex[:8]}"
    port = _free_port()
    start_container(name, port)
    try:
        wait_for_ssh(port)
        yield SshdContainer(name=name, port=port, key_path=keypair)
    finally:
        stop_container(name)


@pytest.fixture
def host(container: SshdContainer) -> HostSpec:
    return HostSpec.model_validate(
        {
            "id": "target",
            "address": container.address,
            "port": container.port,
            "user": "root",
            "ssh_key": str(container.key_path),
            "allowed_paths": ["/opt/stacks"],
        }
    )


@pytest.fixture
async def connector(host: HostSpec, tmp_path: Path) -> AsyncIterator[SSHConnector]:
    conn = SSHConnector(
        host,
        client_key_path=Path(host.ssh_key) if host.ssh_key else None,
        known_hosts_path=tmp_path / "known_hosts",
        strict_host_keys=False,
    )
    async with conn:
        yield conn


@pytest.fixture
def repo(make_repo: Repo, container: SshdContainer) -> Path:
    return make_repo(
        {
            "inventory/hosts.yaml": HOSTS_TEMPLATE.format(
                port=container.port, key=container.key_path.as_posix()
            ),
            "bundles/web/bundle.yaml": BUNDLE,
            "bundles/web/app.conf.j2": "server {{ host.id }}\nport 8080\n",
        }
    )


class TestConnector:
    async def test_host_key_is_pinned_on_first_use(self, host: HostSpec, tmp_path: Path) -> None:
        known_hosts = tmp_path / "known_hosts"
        conn = SSHConnector(
            host, client_key_path=Path(str(host.ssh_key)), known_hosts_path=known_hosts
        )
        async with conn:
            pass

        assert known_hosts.is_file()
        assert f"[127.0.0.1]:{host.port}" in known_hosts.read_text()

    async def test_stat_reports_absent_and_present_files(
        self, connector: SSHConnector, container: SshdContainer
    ) -> None:
        container.exec("sh", "-c", "mkdir -p /opt/stacks && printf 'hello\\n' > /opt/stacks/a")

        stats = await connector.stat_many(["/opt/stacks/a", "/opt/stacks/missing"])

        assert stats["/opt/stacks/a"].exists
        assert stats["/opt/stacks/a"].size == 6
        assert stats["/opt/stacks/a"].owner == "root"
        # sha256 of "hello\n"
        assert stats["/opt/stacks/a"].sha256 == (
            "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
        )
        assert not stats["/opt/stacks/missing"].exists

    async def test_stat_batches_many_paths_in_one_round_trip(
        self, connector: SSHConnector, container: SshdContainer
    ) -> None:
        paths = [f"/opt/stacks/f{i}" for i in range(20)]
        container.exec("sh", "-c", "mkdir -p /opt/stacks && touch " + " ".join(paths))

        stats = await connector.stat_many(paths)

        assert len(stats) == 20
        assert all(s.exists for s in stats.values())

    async def test_write_creates_parent_directories(
        self, connector: SSHConnector, container: SshdContainer
    ) -> None:
        await connector.write_atomic("/opt/stacks/deep/nested/file.conf", b"content\n", mode="0600")

        assert container.read("/opt/stacks/deep/nested/file.conf") == "content\n"
        assert container.stat_mode("/opt/stacks/deep/nested/file.conf") == "600"

    async def test_overwrite_leaves_a_backup(
        self, connector: SSHConnector, container: SshdContainer
    ) -> None:
        await connector.write_atomic("/opt/stacks/a.conf", b"first\n")
        await connector.write_atomic("/opt/stacks/a.conf", b"second\n")

        assert container.read("/opt/stacks/a.conf") == "second\n"
        backups = [f for f in container.list_dir("/opt/stacks") if ".configbot-bak-" in f]
        assert len(backups) == 1
        assert container.read(f"/opt/stacks/{backups[0]}") == "first\n"

    async def test_backups_are_pruned_to_the_retain_limit(
        self, connector: SSHConnector, container: SshdContainer
    ) -> None:
        for i in range(6):
            await connector.write_atomic("/opt/stacks/a.conf", f"v{i}\n".encode(), backup_retain=2)
            # The backup name has one-second resolution, so space the writes out.
            container.exec("sleep", "1.1")

        backups = [f for f in container.list_dir("/opt/stacks") if ".configbot-bak-" in f]
        assert len(backups) <= 2

    async def test_backups_can_be_disabled(
        self, connector: SSHConnector, container: SshdContainer
    ) -> None:
        await connector.write_atomic("/opt/stacks/a.conf", b"one\n", backup_retain=0)
        await connector.write_atomic("/opt/stacks/a.conf", b"two\n", backup_retain=0)

        assert not any(".configbot-bak-" in f for f in container.list_dir("/opt/stacks"))

    async def test_no_temp_files_are_left_behind(
        self, connector: SSHConnector, container: SshdContainer
    ) -> None:
        await connector.write_atomic("/opt/stacks/a.conf", b"data\n")
        assert not any(".configbot-tmp-" in f for f in container.list_dir("/opt/stacks"))

    async def test_write_outside_the_allowlist_is_refused(
        self, connector: SSHConnector, container: SshdContainer
    ) -> None:
        """The real gate, against a real host that would otherwise accept the write."""
        with pytest.raises(PathNotAllowedError):
            await connector.write_atomic("/etc/cron.d/pwned", b"* * * * * root evil\n")

        assert not container.exists("/etc/cron.d/pwned")

    async def test_exec_reports_a_nonzero_exit(self, connector: SSHConnector) -> None:
        result = await connector.exec("exit 3")
        assert result.exit_code == 3
        assert not result.ok

    async def test_exec_times_out_cleanly(self, connector: SSHConnector) -> None:
        with pytest.raises(ConnectorError, match="timed out"):
            await connector.exec("sleep 10", timeout=2)

    async def test_read_text_round_trips_utf8(
        self, connector: SSHConnector, container: SshdContainer
    ) -> None:
        await connector.write_atomic("/opt/stacks/u.conf", "héllo — wörld\n".encode())
        assert await connector.read_text("/opt/stacks/u.conf") == "héllo — wörld\n"


class TestFullCycle:
    async def _planner(self, repo: Path, host: HostSpec, tmp_path: Path) -> Planner:
        inventory = load_inventory(repo)
        renderer = Renderer(repo, inventory, StaticProvider({"bws://p/t": SENTINEL}))

        async def factory(h: HostSpec) -> SSHConnector:
            return SSHConnector(
                h,
                client_key_path=Path(str(h.ssh_key)),
                known_hosts_path=tmp_path / "known_hosts",
            )

        return Planner(inventory, renderer, factory)

    async def _applier(self, host: HostSpec, tmp_path: Path) -> Applier:
        async def factory(_host_id: str) -> SSHConnector:
            return SSHConnector(
                host,
                client_key_path=Path(str(host.ssh_key)),
                known_hosts_path=tmp_path / "known_hosts",
            )

        return Applier(factory)

    async def test_plan_apply_drift_reapply(
        self, repo: Path, host: HostSpec, container: SshdContainer, tmp_path: Path
    ) -> None:
        planner = await self._planner(repo, host, tmp_path)
        applier = await self._applier(host, tmp_path)

        # 1. clean host -> everything is a create
        first = await planner.plan()
        assert [f.change for f in first.files] == [ChangeKind.CREATE]

        # 2. apply
        outcome = await applier.apply(first)
        assert outcome.ok, outcome.failures
        assert outcome.files_written == 1
        assert outcome.actions_run == 1
        assert container.read("/opt/stacks/web/app.conf") == "server target\nport 8080\n"
        assert container.stat_mode("/opt/stacks/web/app.conf") == "640"
        assert container.exists("/opt/stacks/web/.reloaded"), "the action ran"

        # 3. re-plan -> nothing to do
        second = await planner.plan()
        assert [f.change for f in second.files] == [ChangeKind.NOCHANGE]
        assert not second.has_changes

        # 4. someone edits the file on the host
        container.exec("sh", "-c", "echo 'port 9999' > /opt/stacks/web/app.conf")
        third = await planner.plan()
        assert [f.change for f in third.files] == [ChangeKind.UPDATE]
        assert "+port 8080" in third.files[0].diff

        # 5. apply restores it, keeping the drifted copy as a backup
        await applier.apply(third)
        assert container.read("/opt/stacks/web/app.conf") == "server target\nport 8080\n"
        backups = [f for f in container.list_dir("/opt/stacks/web") if ".configbot-bak-" in f]
        assert backups, "the drifted content was preserved"

    async def test_applying_a_second_time_changes_nothing(
        self, repo: Path, host: HostSpec, container: SshdContainer, tmp_path: Path
    ) -> None:
        planner = await self._planner(repo, host, tmp_path)
        applier = await self._applier(host, tmp_path)

        await applier.apply(await planner.plan())
        container.exec("rm", "-f", "/opt/stacks/web/.reloaded")

        outcome = await applier.apply(await planner.plan())

        assert outcome.files_written == 0
        assert outcome.actions_run == 0
        assert not container.exists("/opt/stacks/web/.reloaded"), "no needless service reload"

    async def test_secret_lands_on_the_host_but_not_in_the_plan(
        self, make_repo: Repo, container: SshdContainer, tmp_path: Path
    ) -> None:
        repo = make_repo(
            {
                "inventory/hosts.yaml": HOSTS_TEMPLATE.format(
                    port=container.port, key=container.key_path.as_posix()
                ),
                "bundles/web/bundle.yaml": (
                    "name: web\nhost: target\nfiles:\n"
                    "  - src: env.j2\n    dest: /opt/stacks/web/.env\n    mode: '0600'\n"
                ),
                "bundles/web/env.j2": 'TOKEN={{ secret("bws://p/t") }}\n',
            }
        )
        host = load_inventory(repo).hosts["target"]
        planner = await self._planner(repo, host, tmp_path)
        applier = await self._applier(host, tmp_path)

        plan = await planner.plan()
        await applier.apply(plan)

        assert container.read("/opt/stacks/web/.env") == f"TOKEN={SENTINEL}\n"
        assert container.stat_mode("/opt/stacks/web/.env") == "600"
        assert SENTINEL not in plan.files[0].diff
        assert SENTINEL not in plan.files[0].rendered.redacted
