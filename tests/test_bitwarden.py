"""Bitwarden provider tests against a fake SDK.

The real Secrets Manager is not exercised here — these cover the parts that are
configbot's own logic and would silently misbehave: mapping bws:// references
onto project/key pairs, batching, and failing closed when the backend is down.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import pytest

from configbot.render.bitwarden import BitwardenProvider
from configbot.render.secrets import SecretBackendError, SecretNotFoundError, SecretRef


@dataclass
class FakeResponse:
    data: Any
    success: bool = True
    error_message: str | None = None


@dataclass
class FakeProject:
    id: str
    name: str


@dataclass
class FakeSecret:
    id: str
    key: str
    value: str
    project_id: str | None


@dataclass
class FakeClient:
    """Mimics the shape the SDK returns: a {success, data} envelope around lists."""

    projects_data: list[FakeProject] = field(default_factory=list)
    secrets_data: list[FakeSecret] = field(default_factory=list)
    calls: list[str] = field(default_factory=list)
    fail_on: str | None = None

    def projects(self) -> Any:
        client = self

        class _Projects:
            def list(self, org_id: str) -> FakeResponse:
                client.calls.append("projects.list")
                if client.fail_on == "projects":
                    return FakeResponse(data=None, success=False, error_message="denied")
                return FakeResponse(data=FakeResponse(data=client.projects_data))

        return _Projects()

    def secrets(self) -> Any:
        client = self

        class _Secrets:
            def list(self, org_id: str) -> FakeResponse:
                client.calls.append("secrets.list")
                if client.fail_on == "list":
                    raise RuntimeError("network unreachable")
                return FakeResponse(data=FakeResponse(data=client.secrets_data))

            def get_by_ids(self, ids: list[str]) -> FakeResponse:
                client.calls.append("secrets.get_by_ids")
                wanted = [s for s in client.secrets_data if s.id in ids]
                return FakeResponse(data=FakeResponse(data=wanted))

        return _Secrets()


def make_provider(client: FakeClient, **kw: Any) -> BitwardenProvider:
    provider = BitwardenProvider(access_token="token", organization_id="org-1", **kw)
    provider._connect = lambda: client  # type: ignore[method-assign]
    return provider


@pytest.fixture
def client() -> FakeClient:
    return FakeClient(
        projects_data=[FakeProject(id="p1", name="homelab"), FakeProject(id="p2", name="ssh-keys")],
        secrets_data=[
            FakeSecret(id="s1", key="jellyfin-api-key", value="jf-value", project_id="p1"),
            FakeSecret(id="s2", key="dockerhost1", value="ssh-value", project_id="p2"),
            FakeSecret(id="s3", key="loose", value="orphan", project_id=None),
        ],
    )


class TestResolution:
    async def test_resolves_a_reference_to_its_value(self, client: FakeClient) -> None:
        provider = make_provider(client)
        got = await provider.get(SecretRef.parse("bws://homelab/jellyfin-api-key"))
        assert got.reveal() == "jf-value"

    async def test_project_name_disambiguates_identical_keys(self) -> None:
        """Two projects may both hold a key called 'token'."""
        client = FakeClient(
            projects_data=[FakeProject(id="a", name="alpha"), FakeProject(id="b", name="beta")],
            secrets_data=[
                FakeSecret(id="1", key="token", value="alpha-token", project_id="a"),
                FakeSecret(id="2", key="token", value="beta-token", project_id="b"),
            ],
        )
        provider = make_provider(client)

        assert (await provider.get(SecretRef.parse("bws://alpha/token"))).reveal() == "alpha-token"
        assert (await provider.get(SecretRef.parse("bws://beta/token"))).reveal() == "beta-token"

    async def test_secrets_outside_a_project_are_dropped(self, client: FakeClient) -> None:
        """A project-less secret has no expressible bws:// name.

        There is no reference that could reach it (the schema requires a project
        segment), so it must not be loaded under a guessed name either.
        """
        provider = make_provider(client)
        await provider.warm(set())

        loaded = {str(ref) for ref in provider._values}
        assert loaded == {"bws://homelab/jellyfin-api-key", "bws://ssh-keys/dockerhost1"}
        assert not any("loose" in name for name in loaded)


class TestBatching:
    async def test_the_whole_store_loads_in_three_calls(self, client: FakeClient) -> None:
        """A plan referencing a dozen secrets must not make a dozen round trips."""
        provider = make_provider(client)

        await provider.warm(set())
        for ref in ("bws://homelab/jellyfin-api-key", "bws://ssh-keys/dockerhost1"):
            await provider.get(SecretRef.parse(ref))

        assert client.calls == ["projects.list", "secrets.list", "secrets.get_by_ids"]

    async def test_a_miss_triggers_exactly_one_refresh(self, client: FakeClient) -> None:
        """Covers a secret created after the last load, without retrying forever."""
        provider = make_provider(client)
        with pytest.raises(SecretNotFoundError):
            await provider.get(SecretRef.parse("bws://homelab/absent"))

        assert client.calls.count("secrets.list") == 2


class TestFailsClosed:
    async def test_a_transport_failure_raises_rather_than_returning_empty(self) -> None:
        """Rendering API_KEY= into a live config is worse than failing the plan."""
        client = FakeClient(fail_on="list")
        provider = make_provider(client)

        with pytest.raises(SecretBackendError, match="Bitwarden request failed"):
            await provider.get(SecretRef.parse("bws://homelab/anything"))

    async def test_an_api_level_error_is_surfaced(self) -> None:
        client = FakeClient(fail_on="projects")
        provider = make_provider(client)

        with pytest.raises(SecretBackendError, match="denied"):
            await provider.get(SecretRef.parse("bws://homelab/anything"))

    async def test_a_missing_organization_id_is_a_clear_error(self) -> None:
        provider = BitwardenProvider(access_token="token")
        provider._connect = lambda: FakeClient()  # type: ignore[method-assign]

        with pytest.raises(SecretBackendError, match="bws_organization_id"):
            await provider.get(SecretRef.parse("bws://homelab/anything"))

    async def test_health_check_surfaces_a_broken_backend(self) -> None:
        provider = make_provider(FakeClient(fail_on="list"))
        with pytest.raises(SecretBackendError):
            await provider.health()

    async def test_health_check_passes_when_reachable(self, client: FakeClient) -> None:
        await make_provider(client).health()


class TestSecretHygiene:
    async def test_values_are_wrapped_and_never_repr(self, client: FakeClient) -> None:
        provider = make_provider(client)
        got = await provider.get(SecretRef.parse("bws://homelab/jellyfin-api-key"))

        assert "jf-value" not in repr(got)
        assert "jf-value" not in str(provider._values)

    async def test_close_drops_the_cached_values(self, client: FakeClient) -> None:
        provider = make_provider(client)
        await provider.get(SecretRef.parse("bws://homelab/jellyfin-api-key"))

        await provider.close()

        assert provider._values == {}
        assert provider._loaded is False
