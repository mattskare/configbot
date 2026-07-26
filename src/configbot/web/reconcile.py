"""Background reconcile loop.

Polls the config repo and re-plans when the remote branch moves. It only ever
*plans* — nothing here applies. That is the whole design: the loop keeps the
pending diff current, and a human presses the button.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging

from configbot.repo.git import GitError
from configbot.service import ConfigbotService, ServiceError

log = logging.getLogger(__name__)


class Reconciler:
    def __init__(self, service: ConfigbotService) -> None:
        self.service = service
        self._task: asyncio.Task[None] | None = None
        self._wake = asyncio.Event()
        self._running = False
        self.last_error: str | None = None
        self.last_commit: str | None = None

    async def start(self) -> None:
        if not self.service.settings.repo_url:
            log.info("no repo_url configured; reconcile loop not started")
            return
        self._running = True
        self._task = asyncio.create_task(self._loop(), name="configbot-reconcile")

    async def stop(self) -> None:
        self._running = False
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None

    def trigger(self) -> None:
        """Ask for an immediate pass — used by the webhook endpoint."""
        self._wake.set()

    async def _loop(self) -> None:
        interval = self.service.settings.poll_interval
        # One pass at startup so the dashboard is populated before the first tick.
        await self._pass(force=True)

        while self._running:
            try:
                await asyncio.wait_for(self._wake.wait(), timeout=interval)
                self._wake.clear()
                forced = True
            except TimeoutError:
                forced = False

            await self._pass(force=forced)

    async def _pass(self, *, force: bool) -> None:
        try:
            repo = self.service.git()
            changed = force or not repo.is_cloned or await repo.has_new_commits()
            if not changed:
                return

            commit = await self.service.sync_repo()
            self.last_commit = commit.sha
            log.info("repo at %s “%s”; planning", commit.short_sha, commit.subject)

            plan_id, result = await self.service.plan_and_store()
            self.last_error = None
            log.info(
                "plan #%s: %s create, %s update, %s unchanged",
                plan_id,
                result.count_creates,
                result.count_updates,
                result.count_unchanged,
            )
        except (GitError, ServiceError) as exc:
            self.last_error = str(exc)
            log.warning("reconcile failed: %s", exc)
        except Exception:
            # A crash here would silently kill the loop for the process lifetime.
            log.exception("unexpected error in reconcile loop")
            self.last_error = "unexpected error; see the service log"
