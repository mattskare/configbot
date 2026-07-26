"""Schema for the user's config repo.

This is the contract between what Matt writes by hand and everything downstream,
so validation is strict on purpose: a typo should fail loudly at plan time rather
than quietly produce a file in the wrong place on a live host.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

HostKind = Literal["linux", "proxmox"]

_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_MODE_RE = re.compile(r"^0?[0-7]{3,4}$")

# A secret reference, e.g. bws://homelab/jellyfin-api-key
SECRET_REF_RE = re.compile(r"^bws://[^/\s]+/[^/\s]+$")


class Strict(BaseModel):
    """Reject unknown keys — a misspelled field is a bug, not something to ignore."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


def _normalise_dest(value: str) -> str:
    """Validate and canonicalise a destination path on a target host.

    Rejects anything that is not a clean absolute POSIX path. `..` is rejected
    outright rather than resolved, because a traversal that normalises back inside
    an allowed prefix is still a sign the template is doing something unintended.
    """
    if not value.startswith("/"):
        raise ValueError(f"dest must be an absolute path, got {value!r}")
    if "\\" in value:
        raise ValueError(f"dest must use forward slashes, got {value!r}")
    # The remote stat helper returns tab-delimited, newline-separated records, so
    # a control character in a path would corrupt the parse. No real config path
    # has one.
    if any(ch in value for ch in "\t\n\r\x00"):
        raise ValueError(f"dest must not contain control characters, got {value!r}")

    # Inspect the raw segments, not PurePosixPath.parts: PurePosixPath silently
    # collapses '.' away, so a check against .parts would never see it.
    segments = value.split("/")
    if ".." in segments:
        raise ValueError(f"dest must not contain '..', got {value!r}")
    if "." in segments:
        raise ValueError(f"dest must not contain '.', got {value!r}")

    canonical = str(PurePosixPath(value))
    if canonical != "/" and canonical.endswith("/"):
        canonical = canonical.rstrip("/")
    return canonical


class FileSpec(Strict):
    """One managed file: where its content comes from, and where it lands."""

    src: str | None = None
    """Path relative to the bundle directory. Mutually exclusive with `content`."""
    content: str | None = None
    """Inline content, for one-liners not worth a separate file."""
    dest: str
    mode: str = "0644"
    owner: str | None = None
    group: str | None = None
    template: bool = True
    """False copies bytes verbatim — for files whose syntax collides with Jinja."""
    contains_secrets: bool = False
    """Suppresses line-level diffs in the UI. Implied when the render calls secret()."""

    @field_validator("dest")
    @classmethod
    def _check_dest(cls, v: str) -> str:
        return _normalise_dest(v)

    @field_validator("mode")
    @classmethod
    def _check_mode(cls, v: str) -> str:
        if not _MODE_RE.match(v):
            raise ValueError(f"mode must be 3-4 octal digits, got {v!r}")
        return v if v.startswith("0") else f"0{v}"

    @field_validator("src")
    @classmethod
    def _check_src(cls, v: str | None) -> str | None:
        if v is None:
            return None
        p = PurePosixPath(v.replace("\\", "/"))
        if p.is_absolute() or ".." in p.parts:
            raise ValueError(f"src must be a relative path inside the bundle, got {v!r}")
        return str(p)

    @model_validator(mode="after")
    def _exactly_one_source(self) -> FileSpec:
        if (self.src is None) == (self.content is None):
            raise ValueError(f"file {self.dest!r}: set exactly one of 'src' or 'content'")
        return self

    @property
    def octal_mode(self) -> int:
        return int(self.mode, 8)


class ActionSpec(Strict):
    """A command to run on the target after files change."""

    name: str
    run: str
    when_changed: list[str] = Field(default_factory=lambda: ["*"])
    """Globs matched against this bundle's dest paths. `*` means any change."""
    timeout: int = Field(default=300, ge=1, le=3600)

    @field_validator("run")
    @classmethod
    def _non_empty(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("action 'run' must not be empty")
        return v


class HostSpec(Strict):
    id: str
    kind: HostKind = "linux"
    address: str
    port: int = Field(default=22, ge=1, le=65535)
    user: str = "root"
    enabled: bool = True

    ssh_key: str | None = None
    """Path on the configbot host. Mutually exclusive with ssh_key_secret."""
    ssh_key_secret: str | None = None
    """Secret ref resolving to a private key, e.g. bws://ssh-keys/dockerhost1."""
    known_hosts: str | None = None

    allowed_paths: list[str] = Field(min_length=1)
    """Writable prefixes. The single most important safety control in the schema:
    a rendered dest outside these is rejected at plan time."""

    vars: dict[str, Any] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)

    # --- proxmox only -------------------------------------------------------
    node: str | None = None
    api_token_secret: str | None = None
    verify_tls: bool = True

    @field_validator("id")
    @classmethod
    def _check_id(cls, v: str) -> str:
        if not _ID_RE.match(v):
            raise ValueError(f"host id must be alphanumeric with . _ -, got {v!r}")
        return v

    @field_validator("allowed_paths")
    @classmethod
    def _check_allowed(cls, v: list[str]) -> list[str]:
        out = []
        for p in v:
            norm = _normalise_dest(p)
            if norm == "/":
                raise ValueError(
                    "allowed_paths must not contain '/' — that permits writing anywhere "
                    "on the host, which defeats the control"
                )
            out.append(norm)
        return out

    @field_validator("ssh_key_secret", "api_token_secret")
    @classmethod
    def _check_secret_ref(cls, v: str | None) -> str | None:
        if v is not None and not SECRET_REF_RE.match(v):
            raise ValueError(f"secret ref must look like bws://<project>/<key>, got {v!r}")
        return v

    @model_validator(mode="after")
    def _check_kind_fields(self) -> HostSpec:
        if self.ssh_key and self.ssh_key_secret:
            raise ValueError(f"host {self.id}: set at most one of ssh_key / ssh_key_secret")
        if self.kind == "proxmox":
            if not self.node:
                raise ValueError(f"host {self.id}: kind 'proxmox' requires 'node'")
            if not self.api_token_secret:
                raise ValueError(f"host {self.id}: kind 'proxmox' requires 'api_token_secret'")
        return self

    @property
    def auto_apply(self) -> bool:
        """Proxmox is never auto-applied.

        A bad change on the hypervisor is categorically worse than one inside a
        container, so this is a property rather than a settable field — there is
        deliberately no way to turn it on from the repo.
        """
        return False


class GroupSpec(Strict):
    """Vars shared by every host carrying the matching tag."""

    name: str
    vars: dict[str, Any] = Field(default_factory=dict)


class BundleSpec(Strict):
    name: str
    hosts: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    """Selects every enabled host carrying any of these tags."""
    enabled: bool = True
    prune: bool = False
    """When true, files on the host that this bundle previously managed and that
    have since left the repo are deleted rather than reported as orphans."""
    vars: dict[str, Any] = Field(default_factory=dict)
    files: list[FileSpec] = Field(min_length=1)
    actions: list[ActionSpec] = Field(default_factory=list)

    # Populated by the loader; not part of the YAML.
    directory: str = ""

    @field_validator("name")
    @classmethod
    def _check_name(cls, v: str) -> str:
        if not _ID_RE.match(v):
            raise ValueError(f"bundle name must be alphanumeric with . _ -, got {v!r}")
        return v

    @model_validator(mode="before")
    @classmethod
    def _accept_scalar_host(cls, data: Any) -> Any:
        """Allow `host: dockerhost1` as shorthand for `hosts: [dockerhost1]`."""
        if isinstance(data, dict) and "host" in data:
            data = dict(data)
            host = data.pop("host")
            existing = data.get("hosts") or []
            if isinstance(host, str):
                data["hosts"] = [host, *existing]
            else:
                raise ValueError("'host' must be a string; use 'hosts' for a list")
        return data

    @model_validator(mode="after")
    def _needs_a_target(self) -> BundleSpec:
        if not self.hosts and not self.tags:
            raise ValueError(f"bundle {self.name}: set 'host', 'hosts', or 'tags'")
        dests = [f.dest for f in self.files]
        if len(set(dests)) != len(dests):
            dupes = sorted({d for d in dests if dests.count(d) > 1})
            raise ValueError(f"bundle {self.name}: duplicate dest paths {dupes}")
        return self


class Target(BaseModel):
    """One bundle resolved against one host — the unit the planner works in."""

    model_config = ConfigDict(frozen=True)

    host: HostSpec
    bundle: BundleSpec

    @property
    def key(self) -> str:
        return f"{self.host.id}/{self.bundle.name}"


class Inventory(BaseModel):
    hosts: dict[str, HostSpec]
    groups: dict[str, GroupSpec]
    bundles: list[BundleSpec]

    def targets(self) -> list[Target]:
        """Expand bundles into (host, bundle) pairs.

        Disabled hosts and bundles drop out here, so nothing downstream has to
        remember to check the flags.
        """
        out: list[Target] = []
        for bundle in self.bundles:
            if not bundle.enabled:
                continue
            selected: dict[str, HostSpec] = {}
            for host_id in bundle.hosts:
                host = self.hosts[host_id]
                if host.enabled:
                    selected[host.id] = host
            for tag in bundle.tags:
                for host in self.hosts.values():
                    if host.enabled and tag in host.tags:
                        selected[host.id] = host
            for host in sorted(selected.values(), key=lambda h: h.id):
                out.append(Target(host=host, bundle=bundle))
        return out

    def host_vars(self, host: HostSpec) -> dict[str, Any]:
        """Merge group vars (by tag, in tag order) under the host's own vars."""
        merged: dict[str, Any] = {}
        for tag in host.tags:
            if group := self.groups.get(tag):
                merged.update(group.vars)
        merged.update(host.vars)
        return merged
