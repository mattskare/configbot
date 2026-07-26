"""Thin async wrapper over the system ``git`` binary.

Shelling out rather than using a Python git library is deliberate: cloning over
SSH with a deploy key, host key policy, shallow fetches and submodules are all
things the real git already does correctly.

Every invocation goes through :meth:`GitRepo._run`, which uses argument lists (no
shell), so repo URLs and refs cannot inject commands.
"""

from __future__ import annotations

import asyncio
import logging
import os
import shutil
import stat
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

_SEP = "\x1f"


def _force_rmtree(path: Path) -> None:
    """Remove a tree including git's read-only object files.

    Git marks objects under .git/objects read-only; on Windows that makes plain
    ``shutil.rmtree`` fail with PermissionError. Clearing the bit and retrying is
    a no-op on Linux, where the parent directory's write bit is what matters.
    """

    def _on_error(func: Any, target: str, _exc: BaseException) -> None:
        os.chmod(target, stat.S_IWRITE)
        func(target)

    shutil.rmtree(path, onexc=_on_error)


class GitError(RuntimeError):
    pass


@dataclass(frozen=True)
class CommitInfo:
    sha: str
    subject: str
    author: str
    committed_at: datetime

    @property
    def short_sha(self) -> str:
        return self.sha[:8]


class GitRepo:
    """A configbot-owned checkout of the user's config repo.

    The working tree is treated as disposable: :meth:`sync` hard-resets and cleans
    it. Nothing but configbot should write here.
    """

    def __init__(
        self,
        path: Path,
        *,
        url: str | None = None,
        branch: str = "main",
        ssh_key: Path | None = None,
        known_hosts: Path | None = None,
    ) -> None:
        self.path = Path(path)
        self.url = url
        self.branch = branch
        self.ssh_key = ssh_key
        self.known_hosts = known_hosts

    # --- process plumbing ---------------------------------------------------

    def _env(self) -> dict[str, str]:
        env = dict(os.environ)
        ssh_opts = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15"]
        if self.ssh_key is not None:
            ssh_opts += ["-i", str(self.ssh_key), "-o", "IdentitiesOnly=yes"]
        if self.known_hosts is not None:
            ssh_opts += ["-o", f"UserKnownHostsFile={self.known_hosts}"]
            ssh_opts += ["-o", "StrictHostKeyChecking=yes"]
        else:
            # Trust-on-first-use. Fine for a LAN forge; set known_hosts when the
            # remote is reachable over the public internet.
            ssh_opts += ["-o", "StrictHostKeyChecking=accept-new"]

        env["GIT_SSH_COMMAND"] = " ".join(ssh_opts)
        env["GIT_TERMINAL_PROMPT"] = "0"
        env["GIT_CONFIG_NOSYSTEM"] = "1"
        return env

    async def _run(self, *args: str, cwd: Path | None = None, timeout: int = 120) -> str:
        if shutil.which("git") is None:
            raise GitError("git is not installed or not on PATH")

        proc = await asyncio.create_subprocess_exec(
            "git",
            *args,
            cwd=str(cwd or self.path),
            env=self._env(),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except TimeoutError:
            proc.kill()
            await proc.wait()
            raise GitError(f"git {' '.join(args)} timed out after {timeout}s") from None

        if proc.returncode != 0:
            detail = stderr.decode("utf-8", "replace").strip() or "(no stderr)"
            raise GitError(f"git {' '.join(args)} failed ({proc.returncode}): {detail}")

        return stdout.decode("utf-8", "replace")

    # --- public API ---------------------------------------------------------

    @property
    def is_cloned(self) -> bool:
        return (self.path / ".git").is_dir()

    async def ensure_clone(self) -> None:
        """Clone if absent; verify the remote matches if present."""
        if self.is_cloned:
            await self._verify_remote()
            return

        if not self.url:
            raise GitError("no repo_url configured, cannot clone")

        self.path.parent.mkdir(parents=True, exist_ok=True)
        log.info("cloning %s into %s", self.url, self.path)
        await self._run(
            "clone",
            "--branch",
            self.branch,
            "--single-branch",
            self.url,
            str(self.path),
            cwd=self.path.parent,
            timeout=300,
        )

    async def _verify_remote(self) -> None:
        """Re-clone if repo_url changed, rather than syncing the wrong repo."""
        if not self.url:
            return
        current = (await self._run("remote", "get-url", "origin")).strip()
        if current != self.url:
            log.warning("repo_url changed (%s -> %s); re-cloning", current, self.url)
            _force_rmtree(self.path)
            await self.ensure_clone()

    async def fetch(self) -> None:
        await self._run("fetch", "--prune", "origin", self.branch, timeout=180)

    async def remote_head(self) -> str:
        """SHA of origin/<branch> as of the last fetch."""
        return (await self._run("rev-parse", "FETCH_HEAD")).strip()

    async def head(self) -> CommitInfo:
        raw = await self._run("log", "-1", f"--format=%H{_SEP}%s{_SEP}%an{_SEP}%cI")
        sha, subject, author, iso = raw.strip().split(_SEP)
        return CommitInfo(
            sha=sha,
            subject=subject,
            author=author,
            committed_at=datetime.fromisoformat(iso).astimezone(UTC),
        )

    async def sync(self) -> CommitInfo:
        """Fetch and hard-reset the working tree to the remote branch tip.

        ``clean -xdff`` matters: without it a template deleted upstream would
        linger in the checkout and keep being applied to hosts.
        """
        await self.ensure_clone()
        await self.fetch()
        await self._run("reset", "--hard", "FETCH_HEAD")
        await self._run("clean", "-xdff")
        return await self.head()

    async def has_new_commits(self) -> bool:
        """True when the remote has moved ahead of the local checkout."""
        await self.fetch()
        local = (await self._run("rev-parse", "HEAD")).strip()
        remote = await self.remote_head()
        return local != remote
