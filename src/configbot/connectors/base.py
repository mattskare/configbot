"""Transport-agnostic interface to a managed host.

The planner and applier only ever see this interface, so adding a transport
(Proxmox in M7) does not change them.

Every mutating call goes through :meth:`Connector.guard`, which re-checks the
host's ``allowed_paths``. The loader already rejects a bad ``dest`` at plan time;
this is the second, last-line check immediately before a write touches the host.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from types import TracebackType

from configbot.repo.loader import path_is_allowed
from configbot.repo.schema import HostSpec

BACKUP_MARKER = ".configbot-bak-"
TEMP_MARKER = ".configbot-tmp-"


class ConnectorError(Exception):
    """Any failure talking to a host."""


class PathNotAllowedError(ConnectorError):
    """A write was attempted outside the host's allowed_paths."""


@dataclass(frozen=True)
class RemoteStat:
    """What a managed path currently looks like on the host."""

    path: str
    exists: bool
    sha256: str | None = None
    mode: str | None = None
    owner: str | None = None
    group: str | None = None
    size: int = 0
    is_dir: bool = False

    @classmethod
    def absent(cls, path: str) -> RemoteStat:
        return cls(path=path, exists=False)


@dataclass(frozen=True)
class ExecResult:
    command: str
    exit_code: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.exit_code == 0

    def summary(self) -> str:
        detail = (self.stderr or self.stdout).strip().splitlines()
        tail = detail[-1] if detail else "(no output)"
        return f"exit {self.exit_code}: {tail}"


class Connector(ABC):
    """One connection to one host."""

    def __init__(self, host: HostSpec) -> None:
        self.host = host

    @property
    def host_id(self) -> str:
        return self.host.id

    def guard(self, path: str) -> str:
        """Re-check a path against the host's allowlist immediately before use.

        Defence in depth: the loader validated every ``dest`` at plan time, but
        this is the call that is about to modify a live host, so it verifies
        again rather than trusting an earlier check.
        """
        if not path_is_allowed(path, self.host.allowed_paths):
            raise PathNotAllowedError(
                f"{self.host_id}: refusing to touch {path!r} — outside allowed_paths "
                f"({', '.join(self.host.allowed_paths)})"
            )
        return path

    # --- lifecycle ----------------------------------------------------------

    @abstractmethod
    async def connect(self) -> None: ...

    @abstractmethod
    async def close(self) -> None: ...

    async def __aenter__(self) -> Connector:
        await self.connect()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    # --- reads --------------------------------------------------------------

    @abstractmethod
    async def stat_many(self, paths: list[str]) -> dict[str, RemoteStat]:
        """Stat several paths in one round trip.

        Batched deliberately: a bundle with twenty files should cost one
        connection turn, not twenty.
        """

    @abstractmethod
    async def read_text(self, path: str) -> str:
        """Read a file for diffing. Callers must not use this on secret-bearing files."""

    # --- writes -------------------------------------------------------------

    @abstractmethod
    async def write_atomic(
        self,
        path: str,
        content: bytes,
        *,
        mode: str = "0644",
        owner: str | None = None,
        group: str | None = None,
        backup_retain: int = 5,
    ) -> None:
        """Replace a file atomically, backing up what was there.

        Implementations must write to a temp file in the same directory, set
        ownership and mode on it, then rename over the destination — never
        truncate the live file, which a running service may be reading.
        """

    @abstractmethod
    async def delete(self, path: str) -> None: ...

    @abstractmethod
    async def exec(self, command: str, *, timeout: int = 300) -> ExecResult: ...
