"""SSH/SFTP connector.

asyncssh rather than paramiko because the whole applier is async: a synchronous
SSH library would block the event loop that is streaming run logs to the browser.

Host keys are verified against a configbot-managed ``known_hosts``. Unknown hosts
are trusted on first use and pinned, unless ``strict_host_keys`` is set — an
unverified host key means an attacker in the middle receives the rendered
secrets, so silently disabling verification is not an option.
"""

from __future__ import annotations

import asyncio
import logging
import secrets as pysecrets
import shlex
from pathlib import Path

import asyncssh

from configbot.connectors.base import (
    BACKUP_MARKER,
    TEMP_MARKER,
    Connector,
    ConnectorError,
    ExecResult,
    RemoteStat,
)
from configbot.repo.schema import HostSpec

log = logging.getLogger(__name__)

_FIELD_SEP = "\t"

# Emits one record per path: path, kind (F/D/X), sha256, mode, owner, group, size.
_STAT_SCRIPT = """
for p in {paths}; do
  if [ -d "$p" ]; then
    printf '%s\\tD\\t-\\t%s\\t%s\\t%s\\t0\\n' "$p" "$(stat -c %a "$p")" "$(stat -c %U "$p")" "$(stat -c %G "$p")"
  elif [ -e "$p" ]; then
    printf '%s\\tF\\t%s\\t%s\\t%s\\t%s\\t%s\\n' "$p" "$(sha256sum "$p" | cut -c1-64)" "$(stat -c %a "$p")" "$(stat -c %U "$p")" "$(stat -c %G "$p")" "$(stat -c %s "$p")"
  else
    printf '%s\\tX\\t-\\t-\\t-\\t-\\t0\\n' "$p"
  fi
done
"""


class SSHConnector(Connector):
    def __init__(
        self,
        host: HostSpec,
        *,
        client_key: str | None = None,
        client_key_path: Path | None = None,
        known_hosts_path: Path | None = None,
        strict_host_keys: bool = False,
        connect_timeout: int = 20,
    ) -> None:
        super().__init__(host)
        self._client_key = client_key
        self._client_key_path = client_key_path
        self._known_hosts_path = known_hosts_path
        self._strict_host_keys = strict_host_keys
        self._connect_timeout = connect_timeout

        self._conn: asyncssh.SSHClientConnection | None = None
        self._sftp: asyncssh.SFTPClient | None = None

    # --- connection ---------------------------------------------------------

    def _client_keys(self) -> list[asyncssh.SSHKey] | list[str] | None:
        if self._client_key:
            try:
                return [asyncssh.import_private_key(self._client_key)]
            except (asyncssh.KeyImportError, ValueError) as exc:
                raise ConnectorError(
                    f"{self.host_id}: ssh_key_secret did not contain a usable private key: {exc}"
                ) from None
        if self._client_key_path:
            if not self._client_key_path.is_file():
                raise ConnectorError(
                    f"{self.host_id}: ssh_key {self._client_key_path} does not exist"
                )
            return [str(self._client_key_path)]
        return None  # fall back to the agent / default identities

    async def connect(self) -> None:
        if self._conn is not None:
            return

        try:
            self._conn = await self._open()
            self._sftp = await self._conn.start_sftp_client()
        except ConnectorError:
            raise
        except (OSError, asyncssh.Error) as exc:
            raise ConnectorError(f"{self.host_id}: SSH connection failed: {exc}") from None

    async def _open(self) -> asyncssh.SSHClientConnection:
        options = {
            "host": self.host.address,
            "port": self.host.port,
            "username": self.host.user,
            "client_keys": self._client_keys(),
            "connect_timeout": self._connect_timeout,
            "known_hosts": str(self._known_hosts_path) if self._known_hosts_path else None,
        }

        try:
            return await asyncssh.connect(**options)
        except asyncssh.HostKeyNotVerifiable:
            if self._strict_host_keys or self._known_hosts_path is None:
                raise ConnectorError(
                    f"{self.host_id}: host key is not in {self._known_hosts_path}. "
                    "Add it, or unset strict_host_keys to trust on first use."
                ) from None
            await self._pin_host_key()
            return await asyncssh.connect(**options)

    async def _pin_host_key(self) -> None:
        """Trust on first use: record the host key so later connections verify."""
        assert self._known_hosts_path is not None
        keys = await asyncssh.get_server_host_key(self.host.address, port=self.host.port)
        if keys is None:
            raise ConnectorError(f"{self.host_id}: host offered no usable host key")

        entry_host = (
            self.host.address if self.host.port == 22 else f"[{self.host.address}]:{self.host.port}"
        )
        line = (
            f"{entry_host} {keys.get_algorithm()} {keys.export_public_key().decode().split()[1]}\n"
        )

        self._known_hosts_path.parent.mkdir(parents=True, exist_ok=True)
        with self._known_hosts_path.open("a", encoding="utf-8") as fh:
            fh.write(line)
        log.warning(
            "pinned new host key for %s (%s) — trust on first use",
            self.host_id,
            keys.get_algorithm(),
        )

    async def close(self) -> None:
        if self._sftp is not None:
            self._sftp.exit()
            self._sftp = None
        if self._conn is not None:
            self._conn.close()
            await self._conn.wait_closed()
            self._conn = None

    def _require_conn(self) -> asyncssh.SSHClientConnection:
        if self._conn is None:
            raise ConnectorError(f"{self.host_id}: not connected")
        return self._conn

    def _require_sftp(self) -> asyncssh.SFTPClient:
        if self._sftp is None:
            raise ConnectorError(f"{self.host_id}: SFTP not started")
        return self._sftp

    # --- reads --------------------------------------------------------------

    async def stat_many(self, paths: list[str]) -> dict[str, RemoteStat]:
        if not paths:
            return {}

        script = _STAT_SCRIPT.format(paths=" ".join(shlex.quote(p) for p in paths))
        result = await self.exec(script, timeout=60)
        if not result.ok:
            raise ConnectorError(f"{self.host_id}: stat failed — {result.summary()}")

        out: dict[str, RemoteStat] = {}
        for line in result.stdout.splitlines():
            if not line.strip():
                continue
            fields = line.split(_FIELD_SEP)
            if len(fields) != 7:
                log.debug("%s: unparseable stat record %r", self.host_id, line)
                continue
            path, kind, sha, mode, owner, group, size = fields
            if kind == "X":
                out[path] = RemoteStat.absent(path)
                continue
            out[path] = RemoteStat(
                path=path,
                exists=True,
                is_dir=kind == "D",
                sha256=None if sha == "-" else sha,
                mode=f"0{mode}" if mode and not mode.startswith("0") else mode,
                owner=owner,
                group=group,
                size=int(size) if size.isdigit() else 0,
            )

        for path in paths:
            out.setdefault(path, RemoteStat.absent(path))
        return out

    async def read_text(self, path: str) -> str:
        sftp = self._require_sftp()
        try:
            async with sftp.open(path, "r", encoding="utf-8", errors="replace") as fh:
                return str(await fh.read())
        except (OSError, asyncssh.Error) as exc:
            raise ConnectorError(f"{self.host_id}: cannot read {path}: {exc}") from None

    # --- writes -------------------------------------------------------------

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
        sftp = self._require_sftp()

        directory = str(Path(path).parent).replace("\\", "/")
        temp = f"{path}{TEMP_MARKER}{pysecrets.token_hex(6)}"

        mkdir = await self.exec(f"mkdir -p {shlex.quote(directory)}", timeout=30)
        if not mkdir.ok:
            raise ConnectorError(f"{self.host_id}: cannot create {directory} — {mkdir.summary()}")

        try:
            async with sftp.open(temp, "wb") as fh:
                await fh.write(content)

            await sftp.chmod(temp, int(mode, 8))
            if owner or group:
                spec = f"{owner or ''}:{group or ''}"
                chown = await self.exec(
                    f"chown {shlex.quote(spec)} {shlex.quote(temp)}", timeout=30
                )
                if not chown.ok:
                    raise ConnectorError(
                        f"{self.host_id}: chown {spec} on {path} failed — {chown.summary()}"
                    )

            await self._backup(path, backup_retain)

            # posix_rename overwrites atomically; plain SFTP rename fails when the
            # destination exists.
            await sftp.posix_rename(temp, path)
        except ConnectorError:
            await self._discard(temp)
            raise
        except (OSError, asyncssh.Error) as exc:
            await self._discard(temp)
            raise ConnectorError(f"{self.host_id}: writing {path} failed: {exc}") from None

    async def _backup(self, path: str, retain: int) -> None:
        if retain <= 0:
            return
        quoted = shlex.quote(path)
        script = (
            f"if [ -f {quoted} ]; then "
            f"cp -a {quoted} {quoted}{BACKUP_MARKER}$(date -u +%Y%m%dT%H%M%SZ) && "
            f"ls -1t {quoted}{BACKUP_MARKER}* 2>/dev/null | tail -n +{retain + 1} "
            f"| xargs -r rm -f; fi"
        )
        result = await self.exec(script, timeout=60)
        if not result.ok:
            raise ConnectorError(f"{self.host_id}: backing up {path} failed — {result.summary()}")

    async def _discard(self, temp: str) -> None:
        """Best effort: a leftover temp file must not block the next apply."""
        try:
            await self.exec(f"rm -f {shlex.quote(temp)}", timeout=30)
        except ConnectorError:
            log.warning("%s: could not remove temp file %s", self.host_id, temp)

    async def delete(self, path: str) -> None:
        self.guard(path)
        result = await self.exec(f"rm -f {shlex.quote(path)}", timeout=30)
        if not result.ok:
            raise ConnectorError(f"{self.host_id}: deleting {path} failed — {result.summary()}")

    # --- exec ---------------------------------------------------------------

    async def exec(self, command: str, *, timeout: int = 300) -> ExecResult:
        conn = self._require_conn()
        try:
            completed = await asyncio.wait_for(conn.run(command, check=False), timeout=timeout)
        except TimeoutError:
            raise ConnectorError(
                f"{self.host_id}: command timed out after {timeout}s: {command.splitlines()[0]}"
            ) from None
        except (OSError, asyncssh.Error) as exc:
            raise ConnectorError(f"{self.host_id}: command failed to run: {exc}") from None

        return ExecResult(
            command=command,
            exit_code=completed.exit_status if completed.exit_status is not None else -1,
            stdout=_as_text(completed.stdout),
            stderr=_as_text(completed.stderr),
        )


def _as_text(value: object) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value) if value is not None else ""
