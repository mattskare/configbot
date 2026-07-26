from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from configbot.render.engine import RenderedFile, Renderer, RenderError, sha256_text
from configbot.render.secrets import SecretNotFoundError, StaticProvider
from configbot.repo.loader import load_inventory
from configbot.repo.schema import Inventory

Repo = Callable[[dict[str, str]], Path]

SENTINEL = "SUPERSECRET-a1b2c3d4-NEVER-PERSIST-ME"

HOSTS = """
hosts:
  - id: h1
    address: 10.0.0.1
    allowed_paths: [/opt/stacks]
    tags: [prod]
    vars:
      timezone: America/Chicago
      shared: from-host
    ssh_key_secret: bws://ssh-keys/h1
"""

GROUPS = """
groups:
  - name: prod
    vars:
      log_level: warn
      shared: from-group
"""


def build(root: Path, provider: StaticProvider | None = None) -> tuple[Renderer, Inventory]:
    inventory = load_inventory(root)
    renderer = Renderer(root, inventory, provider or StaticProvider())
    return renderer, inventory


def bundle_yaml(*files: str, **extra: str) -> str:
    body = "name: b\nhost: h1\n"
    for key, value in extra.items():
        body += f"{key}: {value}\n"
    body += "files:\n" + "".join(files)
    return body


class TestBasicRendering:
    async def test_renders_a_template_with_vars(self, make_repo: Repo) -> None:
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/b/bundle.yaml": bundle_yaml(
                    "  - src: t.j2\n    dest: /opt/stacks/out.conf\n"
                ),
                "bundles/b/t.j2": "TZ={{ vars.timezone }}\nhost={{ host.id }}\n",
            }
        )
        renderer, inventory = build(root)
        rendered = await renderer.render_bundle(inventory.targets()[0])

        assert rendered.files[0].redacted == "TZ=America/Chicago\nhost=h1\n"

    async def test_inline_content_is_rendered(self, make_repo: Repo) -> None:
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/b/bundle.yaml": bundle_yaml(
                    '  - content: "id={{ host.id }}"\n    dest: /opt/stacks/out\n'
                ),
            }
        )
        renderer, inventory = build(root)
        rendered = await renderer.render_bundle(inventory.targets()[0])
        assert rendered.files[0].redacted == "id=h1"

    async def test_template_false_copies_verbatim(self, make_repo: Repo) -> None:
        """For files whose syntax collides with Jinja."""
        raw = "this {{ is not }} a template {% endfor %}\n"
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/b/bundle.yaml": bundle_yaml(
                    "  - src: t.raw\n    dest: /opt/stacks/out\n    template: false\n"
                ),
                "bundles/b/t.raw": raw,
            }
        )
        renderer, inventory = build(root)
        rendered = await renderer.render_bundle(inventory.targets()[0])
        assert rendered.files[0].redacted == raw

    async def test_trailing_newline_is_preserved(self, make_repo: Repo) -> None:
        """Config parsers and diffs both care about the final newline."""
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/b/bundle.yaml": bundle_yaml("  - src: t.j2\n    dest: /opt/stacks/o\n"),
                "bundles/b/t.j2": "line\n",
            }
        )
        renderer, inventory = build(root)
        rendered = await renderer.render_bundle(inventory.targets()[0])
        assert rendered.files[0].redacted.endswith("\n")

    async def test_rendering_is_deterministic(self, make_repo: Repo) -> None:
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/b/bundle.yaml": bundle_yaml("  - src: t.j2\n    dest: /opt/stacks/o\n"),
                "bundles/b/t.j2": "{{ vars.timezone }}\n",
            }
        )
        renderer, inventory = build(root)
        first = await renderer.render_bundle(inventory.targets()[0])
        second = await renderer.render_bundle(inventory.targets()[0])
        assert first.files[0].sha256 == second.files[0].sha256


class TestVarPrecedence:
    async def test_bundle_beats_host_beats_group(self, make_repo: Repo) -> None:
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "inventory/groups.yaml": GROUPS,
                "bundles/b/bundle.yaml": bundle_yaml(
                    "  - src: t.j2\n    dest: /opt/stacks/o\n",
                    vars="{shared: from-bundle}",
                ),
                "bundles/b/t.j2": "{{ vars.shared }}|{{ vars.log_level }}|{{ vars.timezone }}\n",
            }
        )
        renderer, inventory = build(root)
        rendered = await renderer.render_bundle(inventory.targets()[0])

        # bundle wins; group-only and host-only values both still reach the template
        assert rendered.files[0].redacted == "from-bundle|warn|America/Chicago\n"

    async def test_host_beats_group(self, make_repo: Repo) -> None:
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "inventory/groups.yaml": GROUPS,
                "bundles/b/bundle.yaml": bundle_yaml("  - src: t.j2\n    dest: /opt/stacks/o\n"),
                "bundles/b/t.j2": "{{ vars.shared }}\n",
            }
        )
        renderer, inventory = build(root)
        rendered = await renderer.render_bundle(inventory.targets()[0])
        assert rendered.files[0].redacted == "from-host\n"


class TestTwoPassSecrets:
    async def test_redacted_shows_a_placeholder_and_real_shows_the_value(
        self, make_repo: Repo
    ) -> None:
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/b/bundle.yaml": bundle_yaml("  - src: t.j2\n    dest: /opt/stacks/.env\n"),
                "bundles/b/t.j2": 'KEY={{ secret("bws://homelab/api-key") }}\n',
            }
        )
        renderer, inventory = build(root, StaticProvider({"bws://homelab/api-key": SENTINEL}))
        rendered = await renderer.render_bundle(inventory.targets()[0])
        file = rendered.files[0]

        assert file.redacted == "KEY=«secret:bws://homelab/api-key»\n"
        assert file.real.reveal() == f"KEY={SENTINEL}\n"

    async def test_hash_is_of_the_real_render_not_the_redacted_one(self, make_repo: Repo) -> None:
        """Otherwise a rotated secret would look like 'no change' and never deploy."""
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/b/bundle.yaml": bundle_yaml("  - src: t.j2\n    dest: /opt/stacks/.env\n"),
                "bundles/b/t.j2": 'KEY={{ secret("bws://homelab/api-key") }}\n',
            }
        )

        renderer, inventory = build(root, StaticProvider({"bws://homelab/api-key": "old-value"}))
        before = (await renderer.render_bundle(inventory.targets()[0])).files[0]

        renderer, inventory = build(root, StaticProvider({"bws://homelab/api-key": "new-value"}))
        after = (await renderer.render_bundle(inventory.targets()[0])).files[0]

        assert before.redacted == after.redacted, "redacted view is value-independent"
        assert before.sha256 != after.sha256, "but the hash must track the real content"
        assert before.sha256 == sha256_text("KEY=old-value\n")

    async def test_discovered_refs_are_reported(self, make_repo: Repo) -> None:
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/b/bundle.yaml": bundle_yaml("  - src: t.j2\n    dest: /opt/stacks/.env\n"),
                "bundles/b/t.j2": ('A={{ secret("bws://p/a") }}\nB={{ secret("bws://p/b") }}\n'),
            }
        )
        renderer, inventory = build(root, StaticProvider({"bws://p/a": "1", "bws://p/b": "2"}))
        file = (await renderer.render_bundle(inventory.targets()[0])).files[0]

        assert {str(r) for r in file.secret_refs} == {"bws://p/a", "bws://p/b"}
        assert file.has_secrets

    async def test_a_file_without_secrets_skips_the_second_pass(self, make_repo: Repo) -> None:
        provider = StaticProvider({})
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/b/bundle.yaml": bundle_yaml("  - src: t.j2\n    dest: /opt/stacks/o\n"),
                "bundles/b/t.j2": "no secrets here\n",
            }
        )
        renderer, inventory = build(root, provider)
        file = (await renderer.render_bundle(inventory.targets()[0])).files[0]

        assert provider.get_calls == []
        assert file.redacted == file.real.reveal()
        assert not file.has_secrets

    async def test_a_missing_secret_fails_the_render(self, make_repo: Repo) -> None:
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/b/bundle.yaml": bundle_yaml("  - src: t.j2\n    dest: /opt/stacks/.env\n"),
                "bundles/b/t.j2": 'KEY={{ secret("bws://homelab/absent") }}\n',
            }
        )
        renderer, inventory = build(root, StaticProvider({}))
        with pytest.raises(SecretNotFoundError):
            await renderer.render_bundle(inventory.targets()[0])

    async def test_malformed_ref_in_a_template_is_a_render_error(self, make_repo: Repo) -> None:
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/b/bundle.yaml": bundle_yaml("  - src: t.j2\n    dest: /opt/stacks/.env\n"),
                "bundles/b/t.j2": 'KEY={{ secret("not-a-ref") }}\n',
            }
        )
        renderer, inventory = build(root, StaticProvider({}))
        with pytest.raises(RenderError, match="malformed secret reference"):
            await renderer.render_bundle(inventory.targets()[0])

    async def test_contains_secrets_flag_holds_even_without_a_secret_call(
        self, make_repo: Repo
    ) -> None:
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/b/bundle.yaml": bundle_yaml(
                    "  - src: t.j2\n    dest: /opt/stacks/o\n    contains_secrets: true\n"
                ),
                "bundles/b/t.j2": "hand-written but sensitive\n",
            }
        )
        renderer, inventory = build(root)
        assert (await renderer.render_bundle(inventory.targets()[0])).files[0].has_secrets


class TestSecretLeakage:
    """Mandatory: a rendered secret must not escape into anything persistable."""

    @pytest.fixture
    async def rendered(self, make_repo: Repo) -> RenderedFile:
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/b/bundle.yaml": bundle_yaml("  - src: t.j2\n    dest: /opt/stacks/.env\n"),
                "bundles/b/t.j2": 'KEY={{ secret("bws://homelab/api-key") }}\n',
            }
        )
        renderer, inventory = build(root, StaticProvider({"bws://homelab/api-key": SENTINEL}))
        return (await renderer.render_bundle(inventory.targets()[0])).files[0]

    def test_not_in_the_redacted_render(self, rendered: RenderedFile) -> None:
        assert SENTINEL not in rendered.redacted

    def test_not_in_the_hash(self, rendered: RenderedFile) -> None:
        assert SENTINEL not in rendered.sha256

    def test_not_in_repr(self, rendered: RenderedFile) -> None:
        """A dataclass repr is the most likely accidental leak into a log line."""
        assert SENTINEL not in repr(rendered)

    def test_not_in_str(self, rendered: RenderedFile) -> None:
        assert SENTINEL not in str(rendered)

    def test_not_in_a_formatted_exception(self, rendered: RenderedFile) -> None:
        """Tracebacks render locals with repr; this is the path that bites people."""
        try:
            raise ValueError(f"boom: {rendered!r}")
        except ValueError as exc:
            assert SENTINEL not in str(exc)

    def test_not_in_the_enclosing_bundle_repr(
        self, make_repo: Repo, rendered: RenderedFile
    ) -> None:
        from configbot.render.engine import RenderedBundle

        inventory = load_inventory(
            make_repo(
                {
                    "inventory/hosts.yaml": HOSTS,
                    "bundles/b/bundle.yaml": bundle_yaml(
                        "  - src: t.j2\n    dest: /opt/stacks/.env\n"
                    ),
                    "bundles/b/t.j2": "x",
                }
            )
        )
        bundle = RenderedBundle(target=inventory.targets()[0], files=[rendered])
        assert SENTINEL not in repr(bundle)

    def test_reveal_is_the_only_accessor_that_returns_it(self, rendered: RenderedFile) -> None:
        assert SENTINEL in rendered.real.reveal()
        assert SENTINEL in rendered.real_bytes().decode()


class TestStrictness:
    async def test_undefined_variable_fails_loudly(self, make_repo: Repo) -> None:
        """A typo must fail the plan, not render an empty value into a live config."""
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/b/bundle.yaml": bundle_yaml("  - src: t.j2\n    dest: /opt/stacks/o\n"),
                "bundles/b/t.j2": "TZ={{ vars.timezoen }}\n",
            }
        )
        renderer, inventory = build(root)
        with pytest.raises(RenderError) as exc:
            await renderer.render_bundle(inventory.targets()[0])
        assert "/opt/stacks/o" in str(exc.value)
        assert "host h1" in str(exc.value)

    async def test_sandbox_blocks_attribute_escapes(self, make_repo: Repo) -> None:
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/b/bundle.yaml": bundle_yaml("  - src: t.j2\n    dest: /opt/stacks/o\n"),
                "bundles/b/t.j2": "{{ ''.__class__.__mro__ }}\n",
            }
        )
        renderer, inventory = build(root)
        with pytest.raises(RenderError):
            await renderer.render_bundle(inventory.targets()[0])

    async def test_host_credentials_are_not_exposed_to_templates(self, make_repo: Repo) -> None:
        """host is a projection, so a careless template cannot interpolate a key ref."""
        root = make_repo(
            {
                "inventory/hosts.yaml": HOSTS,
                "bundles/b/bundle.yaml": bundle_yaml("  - src: t.j2\n    dest: /opt/stacks/o\n"),
                "bundles/b/t.j2": "{{ host.ssh_key_secret }}\n",
            }
        )
        renderer, inventory = build(root)
        with pytest.raises(RenderError):
            await renderer.render_bundle(inventory.targets()[0])


class TestExampleRepo:
    async def test_the_shipped_example_renders(self, example_repo: Path) -> None:
        provider = StaticProvider({"bws://homelab/jellyfin-api-key": SENTINEL})
        inventory = load_inventory(example_repo)
        renderer = Renderer(example_repo, inventory, provider)

        bundles = await renderer.render_all()

        assert len(bundles) == 3
        env_file = next(f for b in bundles for f in b.files if f.dest.endswith(".env"))
        assert SENTINEL not in env_file.redacted
        assert SENTINEL in env_file.real.reveal()

    async def test_one_template_renders_per_host(self, example_repo: Path) -> None:
        """node-exporter is tag-targeted; each host must get its own hostname."""
        inventory = load_inventory(example_repo)
        provider = StaticProvider({"bws://homelab/jellyfin-api-key": SENTINEL})
        renderer = Renderer(example_repo, inventory, provider)

        outputs = {
            b.target.host.id: b.files[0].redacted
            for b in await renderer.render_all()
            if b.target.bundle.name == "node-exporter"
        }

        assert "hostname: dockerhost1" in outputs["dockerhost1"]
        assert "hostname: linuxbox1" in outputs["linuxbox1"]
