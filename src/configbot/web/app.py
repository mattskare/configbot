"""FastAPI application.

Server-rendered Jinja pages with no third-party JavaScript: the only client-side
code is a few lines of vanilla JS using the browser's native EventSource for the
live run log. Nothing to vendor, nothing to rebuild inside an LXC.
"""

from __future__ import annotations

import asyncio
import contextlib
import html
import json
import logging
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException

from configbot.config import Settings, get_settings
from configbot.db.session import Database, get_database
from configbot.service import ConfigbotService
from configbot.web.auth import AuthService
from configbot.web.reconcile import Reconciler
from configbot.web.routes import register_routes

log = logging.getLogger(__name__)

HERE = Path(__file__).parent


def diff_html(diff: str) -> str:
    """Colour a unified diff, escaping first.

    Escaping before wrapping is the whole point: diff bodies come from rendered
    config files, which are attacker-influenced in the sense that a bad template
    could contain markup.
    """
    out: list[str] = []
    for line in diff.splitlines():
        escaped = html.escape(line)
        if line.startswith(("+++", "---", "@@", "#")):
            out.append(f'<span class="meta">{escaped}</span>')
        elif line.startswith("+"):
            out.append(f'<span class="add">{escaped}</span>')
        elif line.startswith("-"):
            out.append(f'<span class="del">{escaped}</span>')
        else:
            out.append(escaped)
    return "\n".join(out)


def create_app(
    settings: Settings | None = None,
    database: Database | None = None,
    service: ConfigbotService | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    settings.ensure_dirs()
    database = database or get_database(settings)
    service = service or ConfigbotService(settings, database)

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        await database.create_all()
        reconciler = Reconciler(app.state.service)
        app.state.reconciler = reconciler
        await reconciler.start()
        try:
            yield
        finally:
            await reconciler.stop()
            await app.state.service.close()

    app = FastAPI(
        title="configbot",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    templates = Jinja2Templates(directory=str(HERE / "templates"))
    templates.env.filters["diff_html"] = diff_html
    templates.env.autoescape = True

    app.state.settings = settings
    app.state.db = database
    app.state.service = service
    app.state.auth = AuthService(database, settings)
    app.state.templates = templates
    app.state.run_events = RunEventBus()

    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")
    register_routes(app)

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        # The one inline <script> is the SSE reader; 'unsafe-inline' is scoped to
        # scripts we ship, and no external origin is permitted at all.
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self'; img-src 'self' data:; connect-src 'self'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        )
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("X-Frame-Options", "DENY")
        return response

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> Response:
        # require_principal signals a browser redirect with a 303 + Location.
        location = (exc.headers or {}).get("Location")
        if location:
            return RedirectResponse(location, status_code=303)
        if "text/html" in request.headers.get("accept", ""):
            return HTMLResponse(
                f"<h1>{exc.status_code}</h1><p>{html.escape(str(exc.detail))}</p>"
                '<p><a href="/">Back</a></p>',
                status_code=exc.status_code,
            )
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

    return app


class RunEventBus:
    """Fans apply-run log lines out to any watching browsers.

    In-memory and best-effort: the authoritative log is in the database, and the
    run page renders that on load. This only makes an in-progress run feel live.
    """

    def __init__(self) -> None:
        self._subscribers: dict[int, set[asyncio.Queue[dict[str, Any]]]] = {}

    def subscribe(self, run_id: int) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=1000)
        self._subscribers.setdefault(run_id, set()).add(queue)
        return queue

    def unsubscribe(self, run_id: int, queue: asyncio.Queue[dict[str, Any]]) -> None:
        watchers = self._subscribers.get(run_id)
        if watchers is None:
            return
        watchers.discard(queue)
        if not watchers:
            self._subscribers.pop(run_id, None)

    def publish(self, run_id: int, event: str, payload: dict[str, Any]) -> None:
        for queue in self._subscribers.get(run_id, set()):
            with contextlib.suppress(asyncio.QueueFull):
                queue.put_nowait({"event": event, "data": json.dumps(payload)})

    def publish_line(self, run_id: int, level: str, host: str | None, message: str) -> None:
        self.publish(
            run_id,
            "line",
            {
                "ts": datetime.now(UTC).strftime("%H:%M:%S"),
                "level": level,
                "host": host,
                "message": message,
            },
        )
