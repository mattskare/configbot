"""HTTP routes.

Every mutating endpoint is a POST behind authentication. GETs never change state,
so a crawler, a prefetch, or a mis-sent link cannot apply configuration.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import logging
from collections.abc import AsyncIterator
from typing import Any
from urllib.parse import quote

from fastapi import FastAPI, Form, HTTPException, Request, status
from fastapi.responses import RedirectResponse, Response, StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from configbot.db.models import (
    ApiToken,
    HostState,
    Plan,
    PlanAction,
    PlanItem,
    PlanStatus,
    Run,
    RunLog,
    RunStatus,
)
from configbot.service import ServiceError
from configbot.web.auth import SESSION_COOKIE, Principal, current_principal, require_principal

log = logging.getLogger(__name__)


def register_routes(app: FastAPI) -> None:
    templates = app.state.templates

    async def render(
        request: Request,
        name: str,
        context: dict[str, Any],
        status_code: int = 200,
    ) -> Response:
        context.setdefault("principal", await current_principal(request))
        context.setdefault("messages", _query_messages(request))
        context.setdefault("active", "")
        response: Response = templates.TemplateResponse(
            request, name, context, status_code=status_code
        )
        return response

    # ---------------------------------------------------------------- auth ---

    @app.get("/login")
    async def login_form(request: Request, next: str = "/") -> Response:
        if await current_principal(request):
            return _redirect("/")
        return await render(
            request,
            "login.html",
            {
                "principal": None,
                "has_user": await app.state.auth.has_user(),
                "next_url": _safe_next(next),
            },
        )

    @app.post("/login")
    async def login(
        request: Request,
        username: str = Form(...),
        password: str = Form(...),
        next: str = Form("/"),
    ) -> Response:
        user = await app.state.auth.authenticate(username, password)
        if user is None:
            return await render(
                request,
                "login.html",
                {
                    "principal": None,
                    "has_user": True,
                    "next_url": _safe_next(next),
                    "messages": [("error", "Incorrect username or password.")],
                },
                status_code=status.HTTP_401_UNAUTHORIZED,
            )

        response = _redirect(_safe_next(next))
        response.set_cookie(
            SESSION_COOKIE,
            app.state.auth.codec.issue(user.username),
            max_age=app.state.settings.session_max_age,
            httponly=True,
            samesite="lax",
            secure=app.state.settings.cookie_secure,
            path="/",
        )
        return response

    @app.post("/logout")
    async def logout() -> Response:
        response = _redirect("/login")
        response.delete_cookie(SESSION_COOKIE, path="/")
        return response

    # ----------------------------------------------------------- dashboard ---

    @app.get("/")
    async def dashboard(request: Request) -> Response:
        await require_principal(request)
        service = app.state.service

        hosts: list[Any] = []
        bundle_count = 0
        repo_error: str | None = None
        try:
            inventory = service.load()
            hosts = sorted(inventory.hosts.values(), key=lambda h: h.id)
            bundle_count = len(inventory.bundles)
        except ServiceError as exc:
            repo_error = str(exc)

        async with app.state.db.session() as session:
            states = {s.host_id: s for s in (await session.scalars(select(HostState))).all()}
            pending = await session.scalar(
                _plans_query().where(Plan.status == PlanStatus.PENDING).limit(1)
            )
            latest = await session.scalar(_plans_query().limit(1))
            drift = 0
            if pending is not None:
                drift = pending.updates

        commit = None
        with contextlib.suppress(Exception):
            repo = service.git()
            if repo.is_cloned:
                commit = await repo.head()

        return await render(
            request,
            "dashboard.html",
            {
                "active": "dashboard",
                "hosts": hosts,
                "bundle_count": bundle_count,
                "states": states,
                "pending": pending,
                "latest_plan": latest,
                "drift": drift,
                "commit": commit,
                "unreachable": sum(1 for s in states.values() if not s.reachable),
                "messages": [("error", repo_error)] if repo_error else [],
            },
        )

    # --------------------------------------------------------------- hosts ---

    @app.get("/hosts")
    async def hosts_page(request: Request) -> Response:
        await require_principal(request)

        hosts: list[Any] = []
        bundles_by_host: dict[str, list[str]] = {}
        error: str | None = None
        try:
            inventory = app.state.service.load()
            hosts = sorted(inventory.hosts.values(), key=lambda h: h.id)
            for target in inventory.targets():
                bundles_by_host.setdefault(target.host.id, []).append(target.bundle.name)
        except ServiceError as exc:
            error = str(exc)

        async with app.state.db.session() as session:
            states = {s.host_id: s for s in (await session.scalars(select(HostState))).all()}

        return await render(
            request,
            "hosts.html",
            {
                "active": "hosts",
                "hosts": hosts,
                "states": states,
                "bundles_by_host": bundles_by_host,
                "error": error,
            },
        )

    @app.get("/bundles")
    async def bundles_page(request: Request) -> Response:
        await require_principal(request)

        bundles: list[Any] = []
        resolved: dict[str, list[str]] = {}
        error: str | None = None
        try:
            inventory = app.state.service.load()
            bundles = sorted(inventory.bundles, key=lambda b: b.name)
            for target in inventory.targets():
                resolved.setdefault(target.bundle.name, []).append(target.host.id)
        except ServiceError as exc:
            error = str(exc)

        return await render(
            request,
            "bundles.html",
            {"active": "bundles", "bundles": bundles, "resolved": resolved, "error": error},
        )

    # --------------------------------------------------------------- plans ---

    @app.get("/plans")
    async def plans_page(request: Request) -> Response:
        await require_principal(request)
        async with app.state.db.session() as session:
            plans = (await session.scalars(_plans_query().limit(50))).all()
        return await render(request, "plans.html", {"active": "plans", "plans": plans})

    @app.get("/plans/{plan_id}")
    async def plan_detail(request: Request, plan_id: int) -> Response:
        await require_principal(request)

        async with app.state.db.session() as session:
            plan = await session.scalar(
                select(Plan)
                .where(Plan.id == plan_id)
                .options(selectinload(Plan.items), selectinload(Plan.actions))
            )
            if plan is None:
                raise HTTPException(status.HTTP_404_NOT_FOUND, "no such plan")
            runs = (
                await session.scalars(
                    select(Run).where(Run.plan_id == plan_id).order_by(Run.started_at.desc())
                )
            ).all()
            items = list(plan.items)
            actions = list(plan.actions)
            plan_status = plan.status

        grouped: dict[str, list[PlanItem]] = {}
        for item in items:
            grouped.setdefault(item.host_id, []).append(item)

        by_host: dict[str, list[PlanAction]] = {}
        for action in actions:
            by_host.setdefault(action.host_id, []).append(action)

        has_changes = any(i.change in ("create", "update") for i in items)
        return await render(
            request,
            "plan_detail.html",
            {
                "active": "plans",
                "plan": plan,
                "grouped": grouped,
                "actions": by_host,
                "runs": runs,
                "host_count": len(grouped),
                "applicable": plan_status == PlanStatus.PENDING and has_changes,
            },
        )

    @app.post("/plans/{plan_id}/apply")
    async def apply_plan(request: Request, plan_id: int) -> Response:
        principal = await require_principal(request)
        try:
            run_id = await _start_apply(app, plan_id, principal)
        except ServiceError as exc:
            return await _plan_detail_with_error(request, render, app, plan_id, str(exc))
        return _redirect(f"/runs/{run_id}")

    # ------------------------------------------------------------- actions ---

    @app.post("/actions/plan")
    async def action_plan(request: Request) -> Response:
        await require_principal(request)
        try:
            plan_id, _ = await app.state.service.plan_and_store()
        except ServiceError as exc:
            async with app.state.db.session() as session:
                plans = (await session.scalars(_plans_query().limit(50))).all()
            return await render(
                request,
                "plans.html",
                {"active": "plans", "plans": plans, "messages": [("error", str(exc))]},
            )
        return _redirect(f"/plans/{plan_id}")

    @app.post("/actions/sync")
    async def action_sync(request: Request) -> Response:
        await require_principal(request)
        try:
            await app.state.service.sync_repo()
            plan_id, _ = await app.state.service.plan_and_store()
        except Exception as exc:
            log.warning("sync failed: %s", exc)
            return _redirect(f"/plans?error={quote(str(exc)[:200])}")
        return _redirect(f"/plans/{plan_id}")

    # ---------------------------------------------------------------- runs ---

    @app.get("/runs")
    async def runs_page(request: Request) -> Response:
        await require_principal(request)
        async with app.state.db.session() as session:
            runs = (
                await session.scalars(select(Run).order_by(Run.started_at.desc()).limit(50))
            ).all()
        return await render(request, "runs.html", {"active": "runs", "runs": runs})

    @app.get("/runs/{run_id}")
    async def run_detail(request: Request, run_id: int) -> Response:
        await require_principal(request)
        async with app.state.db.session() as session:
            run = await session.get(Run, run_id)
            if run is None:
                raise HTTPException(status.HTTP_404_NOT_FOUND, "no such run")
            logs = (
                await session.scalars(
                    select(RunLog).where(RunLog.run_id == run_id).order_by(RunLog.id)
                )
            ).all()
            live = run.status == RunStatus.RUNNING

        return await render(
            request,
            "run_detail.html",
            {"active": "runs", "run": run, "logs": logs, "live": live},
        )

    @app.get("/runs/{run_id}/stream")
    async def run_stream(request: Request, run_id: int) -> Response:
        await require_principal(request)
        bus = app.state.run_events
        queue = bus.subscribe(run_id)

        async def events() -> AsyncIterator[bytes]:
            try:
                while True:
                    if await request.is_disconnected():
                        return
                    try:
                        item = await asyncio.wait_for(queue.get(), timeout=15)
                    except TimeoutError:
                        # Comment frame: keeps proxies from closing an idle stream.
                        yield b": keepalive\n\n"
                        continue

                    payload = f"event: {item['event']}\ndata: {item['data']}\n\n"
                    yield payload.encode("utf-8")
                    if item["event"] == "done":
                        return
            finally:
                bus.unsubscribe(run_id, queue)

        return StreamingResponse(
            events(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    # ------------------------------------------------------------ settings ---

    @app.get("/settings")
    async def settings_page(request: Request) -> Response:
        await require_principal(request)
        async with app.state.db.session() as session:
            tokens = (
                await session.scalars(
                    select(ApiToken)
                    .where(ApiToken.revoked.is_(False))
                    .order_by(ApiToken.created_at.desc())
                )
            ).all()

        secrets_ok, secrets_error = True, None
        try:
            await app.state.service.provider.health()
        except Exception as exc:  # any backend failure is worth surfacing here
            secrets_ok, secrets_error = False, str(exc)

        return await render(
            request,
            "settings.html",
            {
                "active": "settings",
                "settings": app.state.settings,
                "tokens": tokens,
                "secrets_ok": secrets_ok,
                "secrets_error": secrets_error,
                "new_token": request.query_params.get("token"),
            },
        )

    @app.post("/settings/tokens")
    async def create_token(request: Request, name: str = Form(...)) -> Response:
        await require_principal(request)
        token = await app.state.auth.create_api_token(name.strip() or "token")
        # Shown once via the redirect, then never again — only its hash is stored.
        return _redirect(f"/settings?token={token}")

    @app.post("/settings/tokens/{token_id}/revoke")
    async def revoke_token(request: Request, token_id: int) -> Response:
        await require_principal(request)
        async with app.state.db.session() as session:
            record = await session.get(ApiToken, token_id)
            if record is not None:
                record.revoked = True
        return _redirect("/settings")

    # ----------------------------------------------------------------- api ---

    @app.post("/api/webhook")
    async def webhook(request: Request) -> Response:
        """Nudge the reconcile loop when the forge reports a push.

        Signature-verified rather than authenticated, because the caller is a git
        forge with a shared secret, not a user. Unsigned requests are rejected
        outright; there is no unauthenticated path to trigger work.
        """
        secret = app.state.settings.webhook_secret
        if secret is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "webhook is not configured")

        body = await request.body()
        provided = (
            request.headers.get("x-hub-signature-256")
            or request.headers.get("x-gitea-signature")
            or ""
        ).removeprefix("sha256=")

        expected = hmac.new(
            secret.get_secret_value().encode("utf-8"), body, hashlib.sha256
        ).hexdigest()

        if not provided or not hmac.compare_digest(provided, expected):
            log.warning("rejected webhook with a bad signature")
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "bad signature")

        app.state.reconciler.trigger()
        return Response(status_code=status.HTTP_202_ACCEPTED)

    @app.get("/api/status")
    async def api_status(request: Request) -> dict[str, Any]:
        await require_principal(request)
        async with app.state.db.session() as session:
            pending = await session.scalar(
                _plans_query().where(Plan.status == PlanStatus.PENDING).limit(1)
            )
            states = (await session.scalars(select(HostState))).all()

        return {
            "pending_plan": (
                None
                if pending is None
                else {
                    "id": pending.id,
                    "commit": pending.commit_sha,
                    "creates": pending.creates,
                    "updates": pending.updates,
                }
            ),
            "hosts": [
                {"id": s.host_id, "reachable": s.reachable, "error": s.error} for s in states
            ],
        }

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}


# --------------------------------------------------------------- helpers ---


def _plans_query() -> Any:
    return select(Plan).order_by(Plan.created_at.desc())


def _safe_next(target: str) -> str:
    """Only allow same-site relative redirects after login."""
    if not target.startswith("/") or target.startswith("//"):
        return "/"
    return target


def _query_messages(request: Request) -> list[tuple[str, str]]:
    """Surface an `?error=` from a redirect.

    A query parameter rather than a server-side flash store: there is one user,
    redirects are same-tab, and it avoids carrying session state for a banner.
    """
    error = request.query_params.get("error")
    return [("error", error)] if error else []


async def _plan_detail_with_error(
    request: Request,
    render: Any,
    app: FastAPI,
    plan_id: int,
    message: str,
) -> Response:
    """Re-show the plan page with the failure, rather than redirecting it away."""
    return _redirect(f"/plans/{plan_id}?error={quote(message[:300])}")


def _redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=status.HTTP_303_SEE_OTHER)


async def _start_apply(app: FastAPI, plan_id: int, principal: Principal) -> int:
    """Open a run, then apply in the background and return the run id at once.

    The HTTP request must not stay open for the length of an apply, so the run
    row is created synchronously (which is also where validation happens, so
    errors still surface to the user) and the work is handed to a task.
    """
    service = app.state.service
    bus = app.state.run_events

    run_id, expected = await service.prepare_apply(plan_id, triggered_by=principal.name)

    def observe(rid: int, level: Any, host: str | None, message: str) -> None:
        bus.publish_line(rid, str(level), host, message)

    async def run_it() -> None:
        try:
            outcome = await service.execute_apply(plan_id, run_id, expected, on_log=observe)
            bus.publish(run_id, "done", {"status": "success" if outcome.ok else "failed"})
        except ServiceError as exc:
            bus.publish_line(run_id, "error", None, str(exc))
            bus.publish(run_id, "done", {"status": "failed"})
        except Exception:
            log.exception("apply of plan %s crashed", plan_id)
            bus.publish(run_id, "done", {"status": "failed"})

    # Held on app.state so the task is not garbage collected mid-run.
    app.state.apply_tasks = getattr(app.state, "apply_tasks", set())
    task = asyncio.create_task(run_it(), name=f"configbot-apply-{plan_id}")
    app.state.apply_tasks.add(task)
    task.add_done_callback(app.state.apply_tasks.discard)

    return int(run_id)
