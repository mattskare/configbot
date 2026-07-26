from __future__ import annotations

import pytest

from configbot.render.secrets import (
    CachingProvider,
    EnvProvider,
    SecretNotFoundError,
    SecretRef,
    SecretRefError,
    Sensitive,
    StaticProvider,
    build_provider,
)


class TestSecretRef:
    def test_parses_a_well_formed_ref(self) -> None:
        ref = SecretRef.parse("bws://homelab/jellyfin-api-key")
        assert (ref.project, ref.key) == ("homelab", "jellyfin-api-key")
        assert str(ref) == "bws://homelab/jellyfin-api-key"

    @pytest.mark.parametrize(
        "bad",
        [
            "homelab/key",
            "bws://homelab",
            "bws:///key",
            "bws://homelab/",
            "bws://homelab/a/b",
            "bws://home lab/key",
            "",
        ],
    )
    def test_rejects_malformed_refs(self, bad: str) -> None:
        with pytest.raises(SecretRefError):
            SecretRef.parse(bad)

    def test_env_name_mapping(self) -> None:
        ref = SecretRef.parse("bws://homelab/jellyfin-api-key")
        assert ref.env_name == "CONFIGBOT_SECRET_HOMELAB_JELLYFIN_API_KEY"

    def test_refs_are_hashable_and_comparable(self) -> None:
        a = SecretRef.parse("bws://p/k")
        b = SecretRef.parse("bws://p/k")
        assert a == b
        assert len({a, b}) == 1


class TestSensitive:
    """The wrapper exists purely to stop values reaching logs and tracebacks."""

    def test_repr_and_str_never_reveal(self) -> None:
        secret = Sensitive("hunter2-do-not-log")

        assert "hunter2" not in repr(secret)
        assert "hunter2" not in str(secret)
        assert "hunter2" not in f"{secret}"
        assert "hunter2" not in "{}".format(secret)  # noqa: UP032
        assert "hunter2" not in f"{secret!r}"

    def test_reveal_is_the_only_way_out(self) -> None:
        assert Sensitive("v").reveal() == "v"

    def test_length_and_truthiness_do_not_reveal(self) -> None:
        assert len(Sensitive("abc")) == 3
        assert Sensitive("abc")
        assert not Sensitive("")


class TestEnvProvider:
    async def test_reads_from_the_environment(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("CONFIGBOT_SECRET_HOMELAB_KEY", "value-from-env")
        got = await EnvProvider().get(SecretRef.parse("bws://homelab/key"))
        assert got.reveal() == "value-from-env"

    async def test_missing_secret_fails_closed(self) -> None:
        """Never return an empty string — API_KEY= in a live config is worse."""
        with pytest.raises(SecretNotFoundError, match="CONFIGBOT_SECRET_HOMELAB_ABSENT"):
            await EnvProvider().get(SecretRef.parse("bws://homelab/absent"))


class TestCachingProvider:
    async def test_repeated_reads_hit_the_backend_once(self) -> None:
        inner = StaticProvider({"bws://p/k": "v"})
        cached = CachingProvider(inner, ttl=300)
        ref = SecretRef.parse("bws://p/k")

        for _ in range(5):
            assert (await cached.get(ref)).reveal() == "v"

        assert inner.get_calls == ["bws://p/k"]

    async def test_zero_ttl_disables_caching(self) -> None:
        inner = StaticProvider({"bws://p/k": "v"})
        cached = CachingProvider(inner, ttl=0)
        ref = SecretRef.parse("bws://p/k")

        await cached.get(ref)
        await cached.get(ref)

        assert len(inner.get_calls) == 2

    async def test_invalidate_forces_a_refetch(self) -> None:
        inner = StaticProvider({"bws://p/k": "v"})
        cached = CachingProvider(inner, ttl=300)
        ref = SecretRef.parse("bws://p/k")

        await cached.get(ref)
        cached.invalidate()
        await cached.get(ref)

        assert len(inner.get_calls) == 2

    async def test_misses_are_not_cached_as_success(self) -> None:
        cached = CachingProvider(StaticProvider({}), ttl=300)
        with pytest.raises(SecretNotFoundError):
            await cached.get(SecretRef.parse("bws://p/missing"))


class TestBuildProvider:
    def test_env_backend(self) -> None:
        assert isinstance(build_provider("env"), CachingProvider)

    def test_unknown_backend_is_rejected(self) -> None:
        with pytest.raises(Exception, match="unknown secret backend"):
            build_provider("magic")

    def test_bitwarden_without_a_token_is_rejected(self) -> None:
        with pytest.raises(Exception, match="bws_access_token is unset"):
            build_provider("bitwarden")
