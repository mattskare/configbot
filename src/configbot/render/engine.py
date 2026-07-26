"""Template rendering.

Every managed file is rendered **twice**, which is the mechanism that keeps
secrets off the configbot host's disk:

1. **Redacted pass.** ``secret()`` records the reference and returns a stable
   placeholder derived from it. This output is what gets persisted and shown in
   the UI. It also discovers which secrets the template actually uses, so the
   real pass can prefetch them in one batch.
2. **Real pass.** ``secret()`` returns the value. The result is wrapped in
   :class:`~configbot.render.secrets.Sensitive`, lives only in memory inside the
   applier, and is written straight to the target host.

Change detection uses the SHA-256 of the *real* render. That hash is safe to
store and is not reversible back to the plaintext.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from jinja2 import ChoiceLoader, FileSystemLoader, StrictUndefined, TemplateError
from jinja2.sandbox import SandboxedEnvironment

from configbot.render.secrets import (
    SecretProvider,
    SecretRef,
    SecretRefError,
    Sensitive,
)
from configbot.repo.schema import BundleSpec, FileSpec, HostSpec, Inventory, Target

PLACEHOLDER_PREFIX = "«secret:"
PLACEHOLDER_SUFFIX = "»"


def placeholder_for(ref: SecretRef) -> str:
    """The stable stand-in shown wherever a secret would appear.

    Derived from the reference, never from the value, so it is safe to persist
    and stays identical across renders as long as the template does.
    """
    return f"{PLACEHOLDER_PREFIX}{ref}{PLACEHOLDER_SUFFIX}"


class RenderError(Exception):
    """A template failed to render. Always carries bundle/file context."""


@dataclass
class RenderedFile:
    """One file, rendered both ways.

    ``real`` is deliberately a :class:`Sensitive`: the dataclass repr would
    otherwise print rendered secrets into any log line or traceback that touches
    a plan.
    """

    spec: FileSpec
    redacted: str
    real: Sensitive = field(repr=False)
    sha256: str
    secret_refs: frozenset[SecretRef] = frozenset()

    @property
    def dest(self) -> str:
        return self.spec.dest

    @property
    def has_secrets(self) -> bool:
        """True when the render actually resolved a secret, or the author said so."""
        return bool(self.secret_refs) or self.spec.contains_secrets

    def real_bytes(self) -> bytes:
        return self.real.reveal().encode("utf-8")


@dataclass
class RenderedBundle:
    target: Target
    files: list[RenderedFile]

    @property
    def key(self) -> str:
        return self.target.key


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _host_view(host: HostSpec) -> dict[str, Any]:
    """What a template may see about a host.

    An explicit projection rather than the model itself, so credentials on
    HostSpec (ssh_key, api_token_secret) can never be interpolated into a
    rendered file by a careless template.
    """
    return {
        "id": host.id,
        "kind": host.kind,
        "address": host.address,
        "port": host.port,
        "user": host.user,
        "tags": list(host.tags),
        "node": host.node,
    }


def _bundle_view(bundle: BundleSpec) -> dict[str, Any]:
    return {"name": bundle.name, "hosts": list(bundle.hosts), "tags": list(bundle.tags)}


class Renderer:
    """Renders a repo's bundles for their targets."""

    def __init__(self, repo_root: Path, inventory: Inventory, provider: SecretProvider) -> None:
        self.repo_root = Path(repo_root)
        self.inventory = inventory
        self.provider = provider

    def _environment(self, bundle_dir: Path) -> SandboxedEnvironment:
        return SandboxedEnvironment(
            loader=ChoiceLoader(
                [
                    FileSystemLoader(bundle_dir),
                    # Shared macros/partials live at the repo root so several
                    # bundles can {% include %} the same fragment.
                    FileSystemLoader(self.repo_root / "templates"),
                ]
            ),
            # A typo must fail the plan, not quietly render an empty value into a
            # live config file.
            undefined=StrictUndefined,
            # These are config files, not HTML. Escaping would corrupt them.
            autoescape=False,
            keep_trailing_newline=True,
            trim_blocks=False,
            lstrip_blocks=False,
        )

    def _context(self, target: Target) -> dict[str, Any]:
        merged: dict[str, Any] = self.inventory.host_vars(target.host)
        merged.update(target.bundle.vars)
        return {
            "host": _host_view(target.host),
            "bundle": _bundle_view(target.bundle),
            "vars": merged,
            # Lets a template enumerate the estate, e.g. to build a Prometheus
            # scrape config listing every host.
            "hosts": {h.id: _host_view(h) for h in self.inventory.hosts.values()},
        }

    def _bundle_dir(self, bundle: BundleSpec) -> Path:
        return self.repo_root / "bundles" / (bundle.directory or bundle.name)

    async def render_file(self, target: Target, spec: FileSpec) -> RenderedFile:
        """Render one file in both modes."""
        where = f"{target.bundle.name}:{spec.dest} (host {target.host.id})"

        if not spec.template:
            # Verbatim copy — for files whose syntax collides with Jinja.
            raw = self._read_verbatim(spec, target, where)
            return RenderedFile(
                spec=spec,
                redacted=raw,
                real=Sensitive(raw),
                sha256=sha256_text(raw),
                secret_refs=frozenset(),
            )

        env = self._environment(self._bundle_dir(target.bundle))
        context = self._context(target)

        # --- pass 1: redacted, and discover which secrets are referenced ------
        discovered: set[SecretRef] = set()

        def collect_secret(ref: str) -> str:
            try:
                parsed = SecretRef.parse(ref)
            except SecretRefError as exc:
                raise RenderError(f"{where}: {exc}") from None
            discovered.add(parsed)
            return placeholder_for(parsed)

        redacted = self._render(env, spec, context, collect_secret, where)

        # --- pass 2: real values ---------------------------------------------
        if discovered:
            await self.provider.warm(discovered)
            resolved = {ref: await self.provider.get(ref) for ref in discovered}

            def real_secret(ref: str) -> str:
                return resolved[SecretRef.parse(ref)].reveal()

            real = self._render(env, spec, context, real_secret, where)
        else:
            real = redacted

        return RenderedFile(
            spec=spec,
            redacted=redacted,
            real=Sensitive(real),
            sha256=sha256_text(real),
            secret_refs=frozenset(discovered),
        )

    def _read_verbatim(self, spec: FileSpec, target: Target, where: str) -> str:
        if spec.content is not None:
            return spec.content
        assert spec.src is not None  # schema guarantees exactly one of src/content
        path = self._bundle_dir(target.bundle) / spec.src
        try:
            return path.read_text(encoding="utf-8")
        except OSError as exc:
            raise RenderError(f"{where}: cannot read {spec.src}: {exc}") from None

    def _render(
        self,
        env: SandboxedEnvironment,
        spec: FileSpec,
        context: dict[str, Any],
        secret_fn: Any,
        where: str,
    ) -> str:
        env.globals["secret"] = secret_fn
        try:
            template = (
                env.from_string(spec.content)
                if spec.content is not None
                else env.get_template(spec.src or "")
            )
            return template.render(context)
        except RenderError:
            raise
        except TemplateError as exc:
            raise RenderError(f"{where}: {type(exc).__name__}: {exc}") from None

    async def render_bundle(self, target: Target) -> RenderedBundle:
        files = [await self.render_file(target, spec) for spec in target.bundle.files]
        return RenderedBundle(target=target, files=files)

    async def render_all(self) -> list[RenderedBundle]:
        return [await self.render_bundle(t) for t in self.inventory.targets()]
