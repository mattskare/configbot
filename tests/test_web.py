"""Web layer tests, driven through the ASGI app rather than a live server."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

from configbot.config import Settings
from configbot.connectors.base import Connector
from configbot.db.session import Database
from configbot.repo.schema import HostSpec
from configbot.web.app import create_app, diff_html

from fakes import FakeConnector

Repo = Callable[[dict[str, str]], Path]

PASSWORD = "correct-horse-battery-staple"
SENTINEL = "WEB-SECRET-9a8b7c"

HOSTS = """
hosts:
  - id: h1
    address: 10.0.0.1
    allowed_paths: [/opt/stacks]
"""

BUNDLE = """
name: web
host: h1
files:
  - src: app.conf.j2
    dest: /opt/stacks/app.conf
  - src: env.j2
    dest: /opt/stacks/.env
    mode: "0600"
"""


@pytest.fixture
def repo(make_repo: Repo) -> Path:
    return make_repo(
        {
            "inventory/hosts.yaml": HOSTS,
            "bundles/web/bundle.yaml": BUNDLE,
            "bundles/web/app.conf.j2": "server {{ host.id }}\n",
            "bundles/web/env.j2": 'TOKEN={{ secret("bws://p/token") }}\n',
        }
    )


@pytest.fixture
def connector() -> FakeConnector:
    host = HostSpec.model_validate(
        {"id": "h1", "address": "10.0.0.1", "allowed_paths": ["/opt/stacks"]}
    )
    return FakeConnector(host=host)


@pytest.fixture
async def app(
    _isolated_settings: Settings, db: Database, repo: Path, connector: FakeConnector
) -> Any:
    """An app whose checkout is the test repo and whose transport is in-memory."""
    from configbot.render.secrets import StaticProvider
    from configbot.service import ConfigbotService

    # Point the service's checkout at the fixture repo.
    _isolated_settings.data_dir.mkdir(parents=True, exist_ok=True)
    checkout = _isolated_settings.checkout_dir
    checkout.parent.mkdir(parents=True, exist_ok=True)
    if not checkout.exists():
        import shutil

        shutil.copytree(repo, checkout)

    class StubService(ConfigbotService):
        async def _connector(self, host: HostSpec) -> Connector:
            return connector

    service = StubService(
        _isolated_settings, db, provider=StaticProvider({"bws://p/token": SENTINEL})
    )

    application = create_app(_isolated_settings, db, service)
    await db.create_all()
    # Lifespan is not run for ASGITransport, so stand in for what it sets up.
    application.state.reconciler = _NullReconciler()
    return application


class _NullReconciler:
    def __init__(self) -> None:
        self.triggered = 0

    def trigger(self) -> None:
        self.triggered += 1


@pytest.fixture
async def client(app: Any) -> AsyncIterator[AsyncClient]:
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test", follow_redirects=False
    ) as http:
        yield http


@pytest.fixture
async def auth_client(app: Any, client: AsyncClient) -> AsyncClient:
    await app.state.auth.set_password("admin", PASSWORD)
    response = await client.post(
        "/login", data={"username": "admin", "password": PASSWORD, "next": "/"}
    )
    assert response.status_code == 303
    return client


PROTECTED = ["/", "/hosts", "/bundles", "/plans", "/runs", "/settings", "/api/status"]
MUTATING = [
    ("/actions/plan", {}),
    ("/actions/sync", {}),
    ("/plans/1/apply", {}),
    ("/settings/tokens", {"name": "x"}),
    ("/settings/tokens/1/revoke", {}),
]


class TestAuthenticationIsRequired:
    @pytest.mark.parametrize("path", PROTECTED)
    async def test_json_clients_get_401(self, client: AsyncClient, path: str) -> None:
        response = await client.get(path, headers={"Accept": "application/json"})
        assert response.status_code == 401

    @pytest.mark.parametrize("path", PROTECTED)
    async def test_browsers_are_redirected_to_login(self, client: AsyncClient, path: str) -> None:
        """A scripted caller must never receive an HTML login form as a 200."""
        response = await client.get(path, headers={"Accept": "text/html"})
        assert response.status_code == 303
        assert response.headers["location"].startswith("/login")

    @pytest.mark.parametrize(("path", "data"), MUTATING)
    async def test_mutating_endpoints_reject_anonymous_posts(
        self, client: AsyncClient, path: str, data: dict[str, str]
    ) -> None:
        response = await client.post(path, data=data)
        assert response.status_code == 401

    async def test_healthz_is_public(self, client: AsyncClient) -> None:
        assert (await client.get("/healthz")).status_code == 200


class TestLogin:
    async def test_login_page_says_when_no_account_exists(self, client: AsyncClient) -> None:
        body = (await client.get("/login")).text
        assert "configbot user set-password" in body

    async def test_successful_login_sets_a_hardened_cookie(
        self, app: Any, client: AsyncClient
    ) -> None:
        await app.state.auth.set_password("admin", PASSWORD)
        response = await client.post(
            "/login", data={"username": "admin", "password": PASSWORD, "next": "/"}
        )

        assert response.status_code == 303
        cookie = response.headers["set-cookie"]
        assert "HttpOnly" in cookie
        assert "SameSite=lax" in cookie.replace("samesite", "SameSite")

    async def test_wrong_password_is_rejected(self, app: Any, client: AsyncClient) -> None:
        await app.state.auth.set_password("admin", PASSWORD)
        response = await client.post(
            "/login", data={"username": "admin", "password": "wrong", "next": "/"}
        )
        assert response.status_code == 401
        assert "Incorrect username or password" in response.text

    async def test_unknown_user_is_rejected(self, client: AsyncClient) -> None:
        response = await client.post(
            "/login", data={"username": "nobody", "password": "x", "next": "/"}
        )
        assert response.status_code == 401

    async def test_repeated_failures_lock_the_account(self, app: Any, client: AsyncClient) -> None:
        await app.state.auth.set_password("admin", PASSWORD)
        for _ in range(8):
            await client.post("/login", data={"username": "admin", "password": "no"})

        response = await client.post("/login", data={"username": "admin", "password": PASSWORD})
        assert response.status_code == 429

    @pytest.mark.parametrize(
        "target", ["https://evil.example.com", "//evil.example.com", "http://evil"]
    )
    async def test_open_redirect_is_refused(
        self, app: Any, client: AsyncClient, target: str
    ) -> None:
        await app.state.auth.set_password("admin", PASSWORD)
        response = await client.post(
            "/login", data={"username": "admin", "password": PASSWORD, "next": target}
        )
        assert response.headers["location"] == "/"

    async def test_logout_clears_the_cookie(self, auth_client: AsyncClient) -> None:
        response = await auth_client.post("/logout")
        assert response.status_code == 303
        assert 'configbot_session=""' in response.headers["set-cookie"].replace("=;", '="";')


class TestApiTokens:
    async def test_a_token_authenticates_api_requests(self, app: Any, client: AsyncClient) -> None:
        token = await app.state.auth.create_api_token("ci")

        response = await client.get("/api/status", headers={"Authorization": f"Bearer {token}"})

        assert response.status_code == 200
        assert "hosts" in response.json()

    async def test_only_the_hash_is_stored(self, app: Any, db: Database) -> None:
        from sqlalchemy import select

        from configbot.db.models import ApiToken

        token = await app.state.auth.create_api_token("ci")
        async with db.session() as session:
            stored = (await session.scalars(select(ApiToken))).all()

        assert len(stored) == 1
        assert token not in stored[0].token_hash
        assert stored[0].token_hash == hashlib.sha256(token.encode()).hexdigest()

    async def test_a_revoked_token_stops_working(self, app: Any, client: AsyncClient) -> None:
        from sqlalchemy import select

        from configbot.db.models import ApiToken

        token = await app.state.auth.create_api_token("ci")
        async with app.state.db.session() as session:
            record = (await session.scalars(select(ApiToken))).one()
            record.revoked = True

        response = await client.get("/api/status", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 401

    async def test_a_bogus_token_is_rejected(self, client: AsyncClient) -> None:
        response = await client.get(
            "/api/status", headers={"Authorization": "Bearer cb_not-a-real-token"}
        )
        assert response.status_code == 401


class TestWebhook:
    def _sign(self, secret: str, body: bytes) -> str:
        return hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()

    async def test_disabled_when_no_secret_is_configured(self, client: AsyncClient) -> None:
        assert (await client.post("/api/webhook", content=b"{}")).status_code == 404

    async def test_a_correctly_signed_payload_triggers_a_reconcile(
        self, app: Any, client: AsyncClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pydantic import SecretStr

        app.state.settings.webhook_secret = SecretStr("shhh")
        body = b'{"ref":"refs/heads/main"}'

        response = await client.post(
            "/api/webhook",
            content=body,
            headers={"X-Hub-Signature-256": f"sha256={self._sign('shhh', body)}"},
        )

        assert response.status_code == 202
        assert app.state.reconciler.triggered == 1

    async def test_a_bad_signature_is_rejected(self, app: Any, client: AsyncClient) -> None:
        from pydantic import SecretStr

        app.state.settings.webhook_secret = SecretStr("shhh")

        response = await client.post(
            "/api/webhook",
            content=b"{}",
            headers={"X-Hub-Signature-256": "sha256=" + "0" * 64},
        )

        assert response.status_code == 401
        assert app.state.reconciler.triggered == 0

    async def test_an_unsigned_payload_is_rejected(self, app: Any, client: AsyncClient) -> None:
        """There must be no unauthenticated path that makes configbot do work."""
        from pydantic import SecretStr

        app.state.settings.webhook_secret = SecretStr("shhh")

        response = await client.post("/api/webhook", content=b"{}")

        assert response.status_code == 401
        assert app.state.reconciler.triggered == 0


class TestPlanAndApplyThroughTheWeb:
    async def test_plan_button_creates_a_plan(self, auth_client: AsyncClient) -> None:
        response = await auth_client.post("/actions/plan")
        assert response.status_code == 303
        assert response.headers["location"].startswith("/plans/")

    async def test_plan_page_shows_the_files(self, auth_client: AsyncClient) -> None:
        created = await auth_client.post("/actions/plan")
        body = (await auth_client.get(created.headers["location"])).text

        assert "/opt/stacks/app.conf" in body
        assert "/opt/stacks/.env" in body

    async def test_a_rendered_secret_never_reaches_the_browser(
        self, auth_client: AsyncClient
    ) -> None:
        created = await auth_client.post("/actions/plan")
        body = (await auth_client.get(created.headers["location"])).text

        assert SENTINEL not in body
        assert "diff suppressed" in body

    async def test_apply_writes_to_the_host_and_records_a_run(
        self, auth_client: AsyncClient, connector: FakeConnector
    ) -> None:
        created = await auth_client.post("/actions/plan")
        plan_url = created.headers["location"]

        applied = await auth_client.post(f"{plan_url}/apply")
        assert applied.status_code == 303
        assert applied.headers["location"].startswith("/runs/")

        await _wait_for(lambda: "/opt/stacks/.env" in connector.files)

        assert connector.files["/opt/stacks/.env"].content == f"TOKEN={SENTINEL}\n".encode()
        assert connector.files["/opt/stacks/app.conf"].content == b"server h1\n"

    async def test_run_log_page_does_not_contain_secrets(
        self, auth_client: AsyncClient, connector: FakeConnector
    ) -> None:
        created = await auth_client.post("/actions/plan")
        applied = await auth_client.post(f"{created.headers['location']}/apply")
        run_url = applied.headers["location"]

        await _wait_for(lambda: "/opt/stacks/.env" in connector.files)

        body = (await auth_client.get(run_url)).text
        assert SENTINEL not in body
        assert "/opt/stacks/.env" in body, "the log names the file even though the value is hidden"

    async def test_applying_a_nonexistent_plan_is_handled(self, auth_client: AsyncClient) -> None:
        response = await auth_client.post("/plans/9999/apply")
        assert response.status_code == 303
        assert "error=" in response.headers["location"]


class TestSecurityHeaders:
    async def test_csp_and_friends_are_set(self, client: AsyncClient) -> None:
        response = await client.get("/healthz")

        csp = response.headers["content-security-policy"]
        assert "default-src 'self'" in csp
        assert "frame-ancestors 'none'" in csp
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"


class TestDiffRendering:
    def test_markup_in_a_diff_is_escaped(self) -> None:
        """Diff bodies come from rendered config, which could contain markup."""
        rendered = diff_html("+<script>alert(1)</script>")

        assert "<script>" not in rendered
        assert "&lt;script&gt;" in rendered

    def test_added_and_removed_lines_are_classed(self) -> None:
        rendered = diff_html("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new")

        assert 'class="add"' in rendered
        assert 'class="del"' in rendered
        assert 'class="meta"' in rendered


async def _wait_for(predicate: Callable[[], bool], timeout: float = 5.0) -> None:
    """Wait for a background apply task to reach some state.

    The apply deliberately outlives its HTTP request, so tests must wait on the
    effect rather than on the response.
    """
    import asyncio

    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.02)
    raise AssertionError("timed out waiting for the background apply")
