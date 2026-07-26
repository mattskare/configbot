"""Connector construction.

Resolving a host's SSH key is the one step that needs the secret provider, so it
happens here rather than inside the connector — the connector stays a transport
and knows nothing about secret backends.
"""

from __future__ import annotations

from pathlib import Path

from configbot.config import Settings
from configbot.connectors.base import (
    Connector,
    ConnectorError,
    ExecResult,
    PathNotAllowedError,
    RemoteStat,
)
from configbot.connectors.ssh import SSHConnector
from configbot.render.secrets import SecretProvider, SecretRef
from configbot.repo.schema import HostSpec

__all__ = [
    "Connector",
    "ConnectorError",
    "ExecResult",
    "PathNotAllowedError",
    "RemoteStat",
    "SSHConnector",
    "build_connector",
]


async def build_connector(
    host: HostSpec,
    provider: SecretProvider,
    settings: Settings,
) -> Connector:
    """Construct (but do not connect) the right connector for a host."""
    client_key: str | None = None
    if host.ssh_key_secret:
        client_key = (await provider.get(SecretRef.parse(host.ssh_key_secret))).reveal()

    known_hosts = settings.known_hosts_file or (settings.data_dir / "known_hosts")

    if host.kind == "linux":
        return SSHConnector(
            host,
            client_key=client_key,
            client_key_path=Path(host.ssh_key) if host.ssh_key else None,
            known_hosts_path=Path(known_hosts),
            strict_host_keys=settings.strict_host_keys,
            connect_timeout=settings.connect_timeout,
        )

    if host.kind == "proxmox":
        from configbot.connectors.proxmox import ProxmoxConnector

        return ProxmoxConnector(host, provider=provider, settings=settings)

    raise ConnectorError(f"{host.id}: unsupported host kind {host.kind!r}")
