"""Parse a repo checkout into a validated :class:`Inventory`.

Every problem found is collected and reported together rather than raising on the
first one — fixing a repo one error per run is miserable.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

import yaml
from pydantic import ValidationError

from configbot.repo.schema import (
    BundleSpec,
    GroupSpec,
    HostSpec,
    Inventory,
)


@dataclass
class LoadError(Exception):
    """Aggregate of everything wrong with a repo."""

    problems: list[str] = field(default_factory=list)

    def __str__(self) -> str:
        lines = [f"{len(self.problems)} problem(s) in config repo:"]
        lines += [f"  - {p}" for p in self.problems]
        return "\n".join(lines)


def path_is_allowed(dest: str, allowed_paths: list[str]) -> bool:
    """True when ``dest`` sits inside one of ``allowed_paths``.

    Compares path *components*, not string prefixes, so ``/opt/stacks-evil`` is
    correctly rejected against an allowlist of ``/opt/stacks``.
    """
    target = PurePosixPath(dest)
    for allowed in allowed_paths:
        root = PurePosixPath(allowed)
        if target == root or root in target.parents:
            return True
    return False


def _read_yaml(path: Path, problems: list[str]) -> dict[str, Any] | None:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        problems.append(f"{path.name}: cannot read ({exc})")
        return None

    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        problems.append(f"{path.name}: invalid YAML ({exc})")
        return None

    if data is None:
        return {}
    if not isinstance(data, dict):
        problems.append(f"{path.name}: expected a mapping at the top level")
        return None
    return data


def _format_validation_error(source: str, exc: ValidationError) -> list[str]:
    out = []
    for err in exc.errors():
        loc = ".".join(str(p) for p in err["loc"]) or "<root>"
        out.append(f"{source}: {loc}: {err['msg']}")
    return out


def _load_hosts(root: Path, problems: list[str]) -> dict[str, HostSpec]:
    path = root / "inventory" / "hosts.yaml"
    if not path.is_file():
        problems.append("inventory/hosts.yaml is missing")
        return {}

    data = _read_yaml(path, problems)
    if data is None:
        return {}

    entries = data.get("hosts")
    if not isinstance(entries, list) or not entries:
        problems.append("inventory/hosts.yaml: 'hosts' must be a non-empty list")
        return {}

    hosts: dict[str, HostSpec] = {}
    for i, entry in enumerate(entries):
        try:
            host = HostSpec.model_validate(entry)
        except ValidationError as exc:
            problems.extend(_format_validation_error(f"inventory/hosts.yaml[{i}]", exc))
            continue
        if host.id in hosts:
            problems.append(f"inventory/hosts.yaml: duplicate host id {host.id!r}")
            continue
        hosts[host.id] = host
    return hosts


def _load_groups(root: Path, problems: list[str]) -> dict[str, GroupSpec]:
    path = root / "inventory" / "groups.yaml"
    if not path.is_file():
        return {}

    data = _read_yaml(path, problems)
    if data is None:
        return {}

    entries = data.get("groups") or []
    if not isinstance(entries, list):
        problems.append("inventory/groups.yaml: 'groups' must be a list")
        return {}

    groups: dict[str, GroupSpec] = {}
    for i, entry in enumerate(entries):
        try:
            group = GroupSpec.model_validate(entry)
        except ValidationError as exc:
            problems.extend(_format_validation_error(f"inventory/groups.yaml[{i}]", exc))
            continue
        groups[group.name] = group
    return groups


def _load_bundles(root: Path, problems: list[str]) -> list[BundleSpec]:
    bundles_dir = root / "bundles"
    if not bundles_dir.is_dir():
        problems.append("bundles/ directory is missing")
        return []

    bundles: list[BundleSpec] = []
    seen: set[str] = set()

    for bundle_dir in sorted(p for p in bundles_dir.iterdir() if p.is_dir()):
        manifest = bundle_dir / "bundle.yaml"
        rel = f"bundles/{bundle_dir.name}/bundle.yaml"
        if not manifest.is_file():
            problems.append(f"bundles/{bundle_dir.name}/: no bundle.yaml")
            continue

        data = _read_yaml(manifest, problems)
        if data is None:
            continue

        data.setdefault("name", bundle_dir.name)
        try:
            bundle = BundleSpec.model_validate(data)
        except ValidationError as exc:
            problems.extend(_format_validation_error(rel, exc))
            continue

        bundle.directory = bundle_dir.name
        if bundle.name in seen:
            problems.append(f"{rel}: duplicate bundle name {bundle.name!r}")
            continue
        seen.add(bundle.name)

        for spec in bundle.files:
            if spec.src is None:
                continue
            src_path = bundle_dir / spec.src
            if not src_path.is_file():
                problems.append(f"{rel}: src {spec.src!r} does not exist")
            elif not _is_inside(src_path, bundle_dir):
                # Belt and braces: schema already rejects `..`, but a symlink can
                # still point outside the bundle.
                problems.append(f"{rel}: src {spec.src!r} escapes the bundle directory")

        bundles.append(bundle)

    return bundles


def _is_inside(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
    except ValueError:
        return False
    return True


def _check_references(inventory: Inventory, problems: list[str]) -> None:
    """Cross-file checks: host references resolve, and every dest is permitted."""
    for bundle in inventory.bundles:
        rel = f"bundles/{bundle.directory or bundle.name}/bundle.yaml"

        for host_id in bundle.hosts:
            if host_id not in inventory.hosts:
                problems.append(f"{rel}: unknown host {host_id!r}")

        known_tags = {tag for host in inventory.hosts.values() for tag in host.tags}
        for tag in bundle.tags:
            if tag not in known_tags:
                problems.append(f"{rel}: tag {tag!r} matches no host")

    for target in inventory.targets():
        rel = f"bundles/{target.bundle.directory or target.bundle.name}/bundle.yaml"
        for spec in target.bundle.files:
            if not path_is_allowed(spec.dest, target.host.allowed_paths):
                problems.append(
                    f"{rel}: dest {spec.dest!r} is outside allowed_paths for host "
                    f"{target.host.id!r} ({', '.join(target.host.allowed_paths)})"
                )

    # Two bundles writing the same path on the same host would fight each other on
    # every reconcile, alternating the file forever.
    claims: dict[tuple[str, str], list[str]] = {}
    for target in inventory.targets():
        for spec in target.bundle.files:
            claims.setdefault((target.host.id, spec.dest), []).append(target.bundle.name)
    for (host_id, dest), owners in sorted(claims.items()):
        if len(owners) > 1:
            problems.append(
                f"host {host_id!r}: {dest!r} is claimed by multiple bundles "
                f"({', '.join(sorted(owners))})"
            )


def load_inventory(root: Path) -> Inventory:
    """Load and validate a repo checkout.

    Raises :class:`LoadError` listing every problem found.
    """
    root = Path(root)
    problems: list[str] = []

    if not root.is_dir():
        raise LoadError([f"repo path does not exist: {root}"])

    hosts = _load_hosts(root, problems)
    groups = _load_groups(root, problems)
    bundles = _load_bundles(root, problems)

    inventory = Inventory(hosts=hosts, groups=groups, bundles=bundles)

    # Reference checks assume host lookups succeed, so only run them once the
    # per-file parse produced something coherent.
    if hosts:
        valid = [b for b in bundles if all(h in hosts for h in b.hosts)]
        _check_references(
            Inventory(hosts=hosts, groups=groups, bundles=valid),
            problems,
        )
        for bundle in bundles:
            rel = f"bundles/{bundle.directory or bundle.name}/bundle.yaml"
            for host_id in bundle.hosts:
                if host_id not in hosts:
                    problems.append(f"{rel}: unknown host {host_id!r}")

    if problems:
        raise LoadError(sorted(set(problems)))

    return inventory
