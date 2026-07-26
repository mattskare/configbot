from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from configbot.repo.loader import LoadError, load_inventory, path_is_allowed

Repo = Callable[[dict[str, str]], Path]

HOSTS = """
hosts:
  - id: h1
    address: 10.0.0.1
    allowed_paths: [/opt/stacks]
    tags: [docker, prod]
  - id: h2
    address: 10.0.0.2
    allowed_paths: [/opt/stacks, /etc/telegraf]
    tags: [prod]
"""


class TestPathIsAllowed:
    """The single most safety-critical function in the loader."""

    @pytest.mark.parametrize(
        ("dest", "expected"),
        [
            ("/opt/stacks/jellyfin/docker-compose.yml", True),
            ("/opt/stacks", True),
            ("/opt/stacks/a/b/c/d", True),
            # The classic string-prefix bug: a sibling directory whose name merely
            # starts with an allowed prefix must NOT be writable.
            ("/opt/stacks-evil/payload", False),
            ("/opt/stacksevil", False),
            ("/opt", False),
            ("/etc/shadow", False),
            ("/", False),
        ],
    )
    def test_component_wise_matching(self, dest: str, expected: bool) -> None:
        assert path_is_allowed(dest, ["/opt/stacks"]) is expected

    def test_any_of_several_prefixes_matches(self) -> None:
        allowed = ["/opt/stacks", "/etc/telegraf"]
        assert path_is_allowed("/etc/telegraf/telegraf.conf", allowed)
        assert not path_is_allowed("/etc/telegraf-old/x", allowed)

    def test_empty_allowlist_permits_nothing(self) -> None:
        assert not path_is_allowed("/opt/stacks/a", [])


class TestLoadExampleRepo:
    def test_example_repo_is_valid(self, example_repo: Path) -> None:
        """The shipped example must always load — it is the docs and the fixture."""
        inventory = load_inventory(example_repo)
        assert set(inventory.hosts) == {"dockerhost1", "linuxbox1", "pve1"}
        assert {b.name for b in inventory.bundles} == {"jellyfin", "node-exporter"}

    def test_tag_targeting_expands_to_every_tagged_host(self, example_repo: Path) -> None:
        inventory = load_inventory(example_repo)
        node_exporter = [t.host.id for t in inventory.targets() if t.bundle.name == "node-exporter"]
        assert node_exporter == ["dockerhost1", "linuxbox1"]

    def test_pve1_gets_no_bundles(self, example_repo: Path) -> None:
        inventory = load_inventory(example_repo)
        assert [t for t in inventory.targets() if t.host.id == "pve1"] == []

    def test_group_vars_merge_under_host_vars(self, example_repo: Path) -> None:
        inventory = load_inventory(example_repo)
        merged = inventory.host_vars(inventory.hosts["dockerhost1"])
        assert merged["restart_policy"] == "unless-stopped"  # from group 'prod'
        assert merged["docker_network"] == "proxy"  # from group 'docker'
        assert merged["timezone"] == "America/Chicago"  # host's own


class TestLoadErrors:
    def test_missing_hosts_file(self, make_repo: Repo) -> None:
        root = make_repo({"bundles/.keep": ""})
        with pytest.raises(LoadError) as exc:
            load_inventory(root)
        assert any("hosts.yaml is missing" in p for p in exc.value.problems)

    def test_invalid_yaml_is_reported_not_raised(self, make_repo: Repo) -> None:
        root = make_repo({"inventory/hosts.yaml": "hosts: [\n  - id: broken", "bundles/.keep": ""})
        with pytest.raises(LoadError) as exc:
            load_inventory(root)
        assert any("invalid YAML" in p for p in exc.value.problems)

    def test_dest_outside_allowed_paths_is_rejected(self, make_repo: Repo) -> None:
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/bad/bundle.yaml": """
                    name: bad
                    host: h1
                    files:
                      - src: x.j2
                        dest: /etc/shadow
                """,
                "bundles/bad/x.j2": "pwned",
            }
        )
        with pytest.raises(LoadError) as exc:
            load_inventory(root)
        assert any("outside allowed_paths" in p for p in exc.value.problems)

    def test_unknown_host_reference_is_rejected(self, make_repo: Repo) -> None:
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/orphan/bundle.yaml": """
                    name: orphan
                    host: nosuchhost
                    files:
                      - src: x.j2
                        dest: /opt/stacks/x
                """,
                "bundles/orphan/x.j2": "hi",
            }
        )
        with pytest.raises(LoadError) as exc:
            load_inventory(root)
        assert any("unknown host 'nosuchhost'" in p for p in exc.value.problems)

    def test_missing_src_file_is_reported(self, make_repo: Repo) -> None:
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/b/bundle.yaml": """
                    name: b
                    host: h1
                    files:
                      - src: absent.j2
                        dest: /opt/stacks/x
                """,
            }
        )
        with pytest.raises(LoadError) as exc:
            load_inventory(root)
        assert any("does not exist" in p for p in exc.value.problems)

    def test_two_bundles_claiming_one_path_is_rejected(self, make_repo: Repo) -> None:
        """Otherwise the two would overwrite each other on every reconcile forever."""

        def manifest(name: str) -> str:
            return (
                f"name: {name}\nhost: h1\nfiles:\n  - src: x.j2\n    dest: /opt/stacks/shared.yml\n"
            )

        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/one/bundle.yaml": manifest("one"),
                "bundles/one/x.j2": "a",
                "bundles/two/bundle.yaml": manifest("two"),
                "bundles/two/x.j2": "b",
            }
        )
        with pytest.raises(LoadError) as exc:
            load_inventory(root)
        assert any("claimed by multiple bundles" in p for p in exc.value.problems)

    def test_all_problems_are_reported_together(self, make_repo: Repo) -> None:
        """Fixing a repo one error per run would be miserable."""
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/b/bundle.yaml": """
                    name: b
                    host: nosuchhost
                    files:
                      - src: absent.j2
                        dest: /opt/stacks/x
                """,
            }
        )
        with pytest.raises(LoadError) as exc:
            load_inventory(root)
        assert len(exc.value.problems) >= 2

    def test_tag_matching_no_host_is_reported(self, make_repo: Repo) -> None:
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/b/bundle.yaml": """
                    name: b
                    tags: [nonexistent]
                    files:
                      - src: x.j2
                        dest: /opt/stacks/x
                """,
                "bundles/b/x.j2": "hi",
            }
        )
        with pytest.raises(LoadError) as exc:
            load_inventory(root)
        assert any("matches no host" in p for p in exc.value.problems)


class TestDisabledEntities:
    def test_disabled_host_drops_out_of_targets(self, make_repo: Repo) -> None:
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS + "    enabled: false\n",
                "bundles/b/bundle.yaml": """
                    name: b
                    tags: [prod]
                    files:
                      - src: x.j2
                        dest: /opt/stacks/x
                """,
                "bundles/b/x.j2": "hi",
            }
        )
        inventory = load_inventory(root)
        assert [t.host.id for t in inventory.targets()] == ["h1"]

    def test_disabled_bundle_drops_out_of_targets(self, make_repo: Repo) -> None:
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/b/bundle.yaml": """
                    name: b
                    host: h1
                    enabled: false
                    files:
                      - src: x.j2
                        dest: /opt/stacks/x
                """,
                "bundles/b/x.j2": "hi",
            }
        )
        assert load_inventory(root).targets() == []
