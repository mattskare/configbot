"""Proxmox connector tests.

No live Proxmox is involved. What is covered here is configbot's own logic —
API-token parsing, guest listing shape, and the fact that Proxmox hosts can never
be marked auto-apply — not proxmoxer itself.
"""

from __future__ import annotations

from typing import Any

import pytest

from configbot.config import Settings
from configbot.connectors.base import ConnectorError
from configbot.connectors.proxmox import ProxmoxConnector
from configbot.render.secrets import StaticProvider
from configbot.repo.schema import HostSpec

VALID_TOKEN = "root@pam!configbot=3f2b1c00-0000-4000-8000-000000000000"


def make_host(**kw: Any) -> HostSpec:
    return HostSpec.model_validate(
        {
            "id": "pve1",
            "kind": "proxmox",
            "address": "10.0.0.10",
            "node": "pve1",
            "api_token_secret": "bws://proxmox/pve1-token",
            "allowed_paths": ["/etc/pve/local"],
            **kw,
        }
    )


def make_connector(settings: Settings, token: str = VALID_TOKEN) -> ProxmoxConnector:
    provider = StaticProvider({"bws://proxmox/pve1-token": token})
    return ProxmoxConnector(make_host(), provider=provider, settings=settings)


class FakeApi:
    def __init__(self, lxc: list[dict[str, Any]], qemu: list[dict[str, Any]]) -> None:
        self._lxc, self._qemu = lxc, qemu
        self.config: dict[str, Any] = {"hostname": "jellyfin", "memory": 2048}

    def nodes(self, _node: str) -> Any:
        outer = self

        class _Node:
            @property
            def lxc(self) -> Any:
                class _Lxc:
                    def get(self) -> list[dict[str, Any]]:
                        return outer._lxc

                    def __call__(self, _vmid: int) -> Any:
                        class _Guest:
                            @property
                            def config(self) -> Any:
                                class _Config:
                                    def get(self) -> dict[str, Any]:
                                        return outer.config

                                return _Config()

                        return _Guest()

                return _Lxc()

            @property
            def qemu(self) -> Any:
                class _Qemu:
                    def get(self) -> list[dict[str, Any]]:
                        return outer._qemu

                return _Qemu()

        return _Node()


class TestTokenParsing:
    async def test_a_well_formed_token_is_split_into_its_parts(
        self, _isolated_settings: Settings, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        captured: dict[str, Any] = {}

        class FakeProxmoxAPI:
            def __init__(self, host: str, **kw: Any) -> None:
                captured.update({"host": host, **kw})

        import configbot.connectors.proxmox as module

        monkeypatch.setitem(
            __import__("sys").modules,
            "proxmoxer",
            type("m", (), {"ProxmoxAPI": FakeProxmoxAPI}),
        )
        assert module is not None

        connector = make_connector(_isolated_settings)
        await connector._client()

        assert captured["host"] == "10.0.0.10"
        assert captured["user"] == "root@pam"
        assert captured["token_name"] == "configbot"
        assert captured["token_value"] == "3f2b1c00-0000-4000-8000-000000000000"

    async def test_a_token_without_a_value_is_rejected(self, _isolated_settings: Settings) -> None:
        connector = make_connector(_isolated_settings, token="root@pam!configbot")
        with pytest.raises(ConnectorError, match="user@pam!tokenid"):
            await connector._client()

    async def test_a_missing_token_secret_is_rejected(self, _isolated_settings: Settings) -> None:
        host = HostSpec.model_validate(
            {
                "id": "pve1",
                "kind": "proxmox",
                "address": "10.0.0.10",
                "node": "pve1",
                "api_token_secret": "bws://proxmox/pve1-token",
                "allowed_paths": ["/etc/pve/local"],
            }
        )
        connector = ProxmoxConnector(host, provider=StaticProvider({}), settings=_isolated_settings)
        with pytest.raises(Exception, match="not defined"):
            await connector._client()


class TestGuestListing:
    async def test_lxc_and_vms_are_merged_and_sorted(self, _isolated_settings: Settings) -> None:
        connector = make_connector(_isolated_settings)
        connector._api = FakeApi(
            lxc=[{"vmid": "105", "name": "jellyfin", "status": "running"}],
            qemu=[{"vmid": "101", "name": "truenas", "status": "stopped"}],
        )

        guests = await connector.guests()

        assert [g["vmid"] for g in guests] == [101, 105]
        assert [g["kind"] for g in guests] == ["qemu", "lxc"]

    async def test_guest_config_is_returned_as_a_plain_dict(
        self, _isolated_settings: Settings
    ) -> None:
        connector = make_connector(_isolated_settings)
        connector._api = FakeApi(lxc=[], qemu=[])

        config = await connector.guest_config(105)

        assert config == {"hostname": "jellyfin", "memory": 2048}


class TestSafety:
    def test_proxmox_hosts_can_never_auto_apply(self) -> None:
        """A mistake on the hypervisor is worse than one inside a container.

        There is deliberately no repo-side switch to turn this on.
        """
        assert make_host().auto_apply is False

    def test_the_path_allowlist_still_applies(self, _isolated_settings: Settings) -> None:
        connector = make_connector(_isolated_settings)

        connector.guard("/etc/pve/local/anything")
        with pytest.raises(Exception, match="outside allowed_paths"):
            connector.guard("/etc/shadow")

    def test_node_is_required_before_any_api_call(self, _isolated_settings: Settings) -> None:
        connector = make_connector(_isolated_settings)
        connector.host.node = None  # type: ignore[misc]

        with pytest.raises(ConnectorError, match="no Proxmox node"):
            _ = connector.node
