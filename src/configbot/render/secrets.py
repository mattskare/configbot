"""Secret resolution.

The provider interface is deliberately tiny so the render engine never learns
which backend it is talking to. ``EnvProvider`` exists so tests and local
development never need a live Bitwarden; ``BitwardenProvider`` (M6) plugs in here
without the engine changing.

Every provider must **fail closed**: a backend that cannot be reached raises
rather than returning an empty string, because silently rendering
``API_KEY=`` into a live config is worse than not rendering at all.
"""

from __future__ import annotations

import os
import re
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass

SECRET_REF_RE = re.compile(r"^bws://(?P<project>[^/\s]+)/(?P<key>[^/\s]+)$")


class SecretError(Exception):
    """Base for every secret failure. Always fatal to a plan or apply."""


class SecretRefError(SecretError):
    """The reference is malformed."""


class SecretNotFoundError(SecretError):
    """The backend answered, but has no such secret."""


class SecretBackendError(SecretError):
    """The backend could not be reached or refused the request."""


@dataclass(frozen=True)
class SecretRef:
    project: str
    key: str

    @classmethod
    def parse(cls, ref: str) -> SecretRef:
        match = SECRET_REF_RE.match(ref.strip())
        if not match:
            raise SecretRefError(
                f"malformed secret reference {ref!r}; expected bws://<project>/<key>"
            )
        return cls(project=match["project"], key=match["key"])

    def __str__(self) -> str:
        return f"bws://{self.project}/{self.key}"

    @property
    def env_name(self) -> str:
        """Environment variable name used by :class:`EnvProvider`."""
        slug = re.sub(r"[^A-Za-z0-9]+", "_", f"{self.project}_{self.key}").upper().strip("_")
        return f"CONFIGBOT_SECRET_{slug}"


class Sensitive:
    """A value that must never be logged, persisted, or repr'd.

    Python's default ``repr`` is the main leak vector here — an exception
    traceback, a log line with ``%r``, or a debugger will happily print a raw
    ``str``. Wrapping forces every read to be an explicit ``.reveal()`` call that
    is greppable in review.
    """

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "<Sensitive: redacted>"

    __str__ = __repr__

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Sensitive) and self._value == other._value

    def __hash__(self) -> int:
        return hash(self._value)

    def __bool__(self) -> bool:
        return bool(self._value)

    def __len__(self) -> int:
        return len(self._value)


class SecretProvider(ABC):
    """Resolve ``bws://project/key`` references to values."""

    @abstractmethod
    async def get(self, ref: SecretRef) -> Sensitive:
        """Return one secret. Raises rather than returning a default."""

    async def warm(self, refs: set[SecretRef]) -> None:
        """Prefetch a batch.

        Optional: the default is a no-op because not every backend benefits. A
        40-file render should not make 40 round trips, so backends that support
        listing should override this.
        """
        return None

    async def health(self) -> None:
        """Raise :class:`SecretBackendError` if the backend is unusable."""
        return None

    async def close(self) -> None:
        return None


class EnvProvider(SecretProvider):
    """Reads from the environment. For development and tests only.

    ``bws://homelab/jellyfin-api-key`` maps to
    ``CONFIGBOT_SECRET_HOMELAB_JELLYFIN_API_KEY``.
    """

    async def get(self, ref: SecretRef) -> Sensitive:
        try:
            return Sensitive(os.environ[ref.env_name])
        except KeyError:
            raise SecretNotFoundError(
                f"{ref} is not set (looked for environment variable {ref.env_name})"
            ) from None


class StaticProvider(SecretProvider):
    """An in-memory map. Used by the test suite."""

    def __init__(self, values: dict[str, str] | None = None) -> None:
        self._values = dict(values or {})
        self.get_calls: list[str] = []

    async def get(self, ref: SecretRef) -> Sensitive:
        self.get_calls.append(str(ref))
        try:
            return Sensitive(self._values[str(ref)])
        except KeyError:
            raise SecretNotFoundError(f"{ref} is not defined") from None


class CachingProvider(SecretProvider):
    """TTL cache in front of another provider.

    A plan renders every bundle, and several bundles commonly share a secret;
    without this each reference would be a separate backend call. The cache is
    process-memory only and is never written to disk.
    """

    def __init__(self, inner: SecretProvider, ttl: float = 300.0) -> None:
        self._inner = inner
        self._ttl = ttl
        self._cache: dict[SecretRef, tuple[float, Sensitive]] = {}

    async def get(self, ref: SecretRef) -> Sensitive:
        now = time.monotonic()
        if entry := self._cache.get(ref):
            fetched_at, value = entry
            if self._ttl > 0 and now - fetched_at < self._ttl:
                return value

        value = await self._inner.get(ref)
        self._cache[ref] = (now, value)
        return value

    async def warm(self, refs: set[SecretRef]) -> None:
        await self._inner.warm(refs)

    async def health(self) -> None:
        await self._inner.health()

    async def close(self) -> None:
        self.invalidate()
        await self._inner.close()

    def invalidate(self) -> None:
        self._cache.clear()


def build_provider(
    backend: str,
    *,
    access_token: str | None = None,
    organization_id: str | None = None,
    state_file: str | None = None,
    cache_ttl: float = 300.0,
) -> SecretProvider:
    """Construct the configured provider.

    The Bitwarden SDK is imported lazily so that the core package installs and
    runs without the Rust-backed wheel.
    """
    inner: SecretProvider
    if backend == "env":
        inner = EnvProvider()
    elif backend == "bitwarden":
        # Config is checked before the import so a missing token reports the
        # actual problem rather than a confusing ImportError.
        if not access_token:
            raise SecretBackendError("secret_backend is 'bitwarden' but bws_access_token is unset")

        from configbot.render.bitwarden import BitwardenProvider

        inner = BitwardenProvider(
            access_token=access_token,
            organization_id=organization_id,
            state_file=state_file,
        )
    else:
        raise SecretBackendError(f"unknown secret backend {backend!r}")

    return CachingProvider(inner, ttl=cache_ttl)
