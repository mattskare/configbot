"""In-memory Connector for testing planner/applier logic without a host.

Deliberately routes writes and deletes through ``Connector.guard`` so the path
allowlist is exercised here too, not only in the real SSH connector.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from configbot.connectors.base import (
    BACKUP_MARKER,
    Connector,
    ConnectorError,
    ExecResult,
    RemoteStat,
)
from configbot.repo.schema import HostSpec


@dataclass
class FakeFile:
    content: bytes
    mode: str = "0644"
    owner: str = "root"
    group: str = "root"


@dataclass
class FakeConnector(Connector):
    """A fake host filesystem.

    ``fail_writes_to`` and ``fail_commands`` let tests drive the partial-failure
    paths that are otherwise hard to reach.
    """

    host: HostSpec
    files: dict[str, FakeFile] = field(default_factory=dict)
    commands: list[str] = field(default_factory=list)
    connected: bool = False
    connect_error: str | None = None
    fail_writes_to: set[str] = field(default_factory=set)
    fail_commands: set[str] = field(default_factory=set)
    corrupt_writes_to: set[str] = field(default_factory=set)
    """Paths where the write silently stores different bytes — exercises verify()."""

    def __post_init__(self) -> None:
        Connector.__init__(self, self.host)

    async def connect(self) -> None:
        if self.connect_error:
            raise ConnectorError(f"{self.host_id}: {self.connect_error}")
        self.connected = True

    async def close(self) -> None:
        self.connected = False

    async def stat_many(self, paths: list[str]) -> dict[str, RemoteStat]:
        out: dict[str, RemoteStat] = {}
        for path in paths:
            file = self.files.get(path)
            if file is None:
                out[path] = RemoteStat.absent(path)
            else:
                out[path] = RemoteStat(
                    path=path,
                    exists=True,
                    sha256=hashlib.sha256(file.content).hexdigest(),
                    mode=file.mode,
                    owner=file.owner,
                    group=file.group,
                    size=len(file.content),
                )
        return out

    async def read_text(self, path: str) -> str:
        file = self.files.get(path)
        if file is None:
            raise ConnectorError(f"{self.host_id}: {path} not found")
        return file.content.decode("utf-8")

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
        self.guard(path)
        if path in self.fail_writes_to:
            raise ConnectorError(f"{self.host_id}: simulated write failure for {path}")

        if backup_retain > 0 and path in self.files:
            self.files[f"{path}{BACKUP_MARKER}test"] = self.files[path]

        stored = b"corrupted" if path in self.corrupt_writes_to else content
        self.files[path] = FakeFile(
            content=stored,
            mode=mode,
            owner=owner or "root",
            group=group or "root",
        )

    async def delete(self, path: str) -> None:
        self.guard(path)
        self.files.pop(path, None)

    async def exec(self, command: str, *, timeout: int = 300) -> ExecResult:
        self.commands.append(command)
        if command in self.fail_commands:
            return ExecResult(command=command, exit_code=1, stdout="", stderr="simulated failure")
        return ExecResult(command=command, exit_code=0, stdout="ok", stderr="")
