"""Proxmox VE connector.

A Proxmox node is a Debian box, and the PVE REST API has no general-purpose
filesystem endpoint — so file operations go over SSH exactly as they do for any
other Linux host, and this class extends :class:`SSHConnector` rather than
replacing it.

What the API is genuinely better at is inventory: enumerating guests and reading
LXC/VM configuration. That is what :meth:`guests` and :meth:`guest_config` are
for, and it is why proxmoxer is here at all.

Pushing a file *into* a container is expressed as a normal bundle action
(``pct push <vmid> <src> <dest>``) rather than a bespoke transport, so it shows up
in the plan like every other command.
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any

from configbot.config import Settings
from configbot.connectors.base import ConnectorError
from configbot.connectors.ssh import SSHConnector
from configbot.render.secrets import SecretProvider, SecretRef
from configbot.repo.schema import HostSpec

log = logging.getLogger(__name__)


class ProxmoxConnector(SSHConnector):
    def __init__(
        self,
        host: HostSpec,
        *,
        provider: SecretProvider,
        settings: Settings,
    ) -> None:
        super().__init__(
            host,
            client_key_path=Path(host.ssh_key) if host.ssh_key else None,
            known_hosts_path=Path(settings.known_hosts_file or settings.data_dir / "known_hosts"),
            strict_host_keys=settings.strict_host_keys,
            connect_timeout=settings.connect_timeout,
        )
        self._provider = provider
        self._api: Any = None

    @property
    def node(self) -> str:
        if not self.host.node:
            raise ConnectorError(f"{self.host_id}: no Proxmox node configured")
        return self.host.node

    async def connect(self) -> None:
        # The SSH key may itself live in the secret store, so it is resolved here
        # rather than in __init__, which cannot await.
        if self.host.ssh_key_secret and self._client_key is None:
            self._client_key = (
                await self._provider.get(SecretRef.parse(self.host.ssh_key_secret))
            ).reveal()
        await super().connect()

    # --- REST API -----------------------------------------------------------

    async def _client(self) -> Any:
        if self._api is not None:
            return self._api

        try:
            from proxmoxer import ProxmoxAPI
        except ImportError as exc:
            raise ConnectorError("the proxmoxer package is not installed") from exc

        if not self.host.api_token_secret:
            raise ConnectorError(f"{self.host_id}: api_token_secret is not set")

        token = (await self._provider.get(SecretRef.parse(self.host.api_token_secret))).reveal()
        user_and_name, _, value = token.partition("=")
        if not value:
            raise ConnectorError(
                f"{self.host_id}: api token must look like 'user@pam!tokenid=<uuid>'"
            )
        user, _, token_name = user_and_name.partition("!")

        def _connect() -> Any:
            return ProxmoxAPI(
                self.host.address,
                user=user,
                token_name=token_name,
                token_value=value,
                verify_ssl=self.host.verify_tls,
            )

        try:
            self._api = await asyncio.to_thread(_connect)
        except Exception as exc:  # proxmoxer surfaces several unrelated types
            raise ConnectorError(f"{self.host_id}: Proxmox API connection failed: {exc}") from exc

        return self._api

    async def guests(self) -> list[dict[str, Any]]:
        """Every LXC and VM on this node, for inventory display."""
        api = await self._client()

        def _fetch() -> list[dict[str, Any]]:
            node = api.nodes(self.node)
            out: list[dict[str, Any]] = []
            for kind, listing in (("lxc", node.lxc.get()), ("qemu", node.qemu.get())):
                for guest in listing:
                    out.append(
                        {
                            "vmid": int(guest["vmid"]),
                            "name": guest.get("name", ""),
                            "kind": kind,
                            "status": guest.get("status", "unknown"),
                        }
                    )
            return sorted(out, key=lambda g: g["vmid"])

        try:
            return await asyncio.to_thread(_fetch)
        except ConnectorError:
            raise
        except Exception as exc:
            raise ConnectorError(f"{self.host_id}: listing guests failed: {exc}") from exc

    async def guest_config(self, vmid: int, kind: str = "lxc") -> dict[str, Any]:
        api = await self._client()

        def _fetch() -> dict[str, Any]:
            node = api.nodes(self.node)
            endpoint = node.lxc if kind == "lxc" else node.qemu
            return dict(endpoint(vmid).config.get())

        try:
            return await asyncio.to_thread(_fetch)
        except Exception as exc:
            raise ConnectorError(
                f"{self.host_id}: reading config for {kind} {vmid} failed: {exc}"
            ) from exc

    async def close(self) -> None:
        self._api = None
        await super().close()
