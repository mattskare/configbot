"""Single-user authentication.

Anything that reaches this app can write config to every managed host and can
trigger renders that decrypt secrets, so there is no anonymous mode and no
default password: the account only exists once `configbot user set-password`
has created it.

Sessions are signed cookies (no server-side session table); API tokens are
stored only as SHA-256 hashes and shown to the user exactly once.
"""

from __future__ import annotations

import hashlib
import logging
import secrets
from datetime import UTC, datetime, timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from fastapi import Depends, HTTPException, Request, status
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sqlalchemy import select

from configbot.config import Settings
from configbot.db.models import ApiToken, User
from configbot.db.session import Database

log = logging.getLogger(__name__)

SESSION_COOKIE = "configbot_session"
_hasher = PasswordHasher()

# Deliberately coarse: this is a homelab tool with one account, so the goal is
# only to make online guessing pointless, not to run a full lockout policy.
MAX_FAILED_LOGINS = 8
LOCKOUT = timedelta(minutes=15)


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(stored_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def hash_token(token: str) -> str:
    """API tokens are high-entropy, so a plain SHA-256 is the right primitive.

    (Argon2 would be pointless here and would slow every API request.)
    """
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_token() -> str:
    return f"cb_{secrets.token_urlsafe(32)}"


class SessionCodec:
    def __init__(self, secret: str, max_age: int) -> None:
        self._serializer = URLSafeTimedSerializer(secret, salt="configbot-session")
        self._max_age = max_age

    def issue(self, username: str) -> str:
        return self._serializer.dumps({"u": username})

    def read(self, raw: str) -> str | None:
        try:
            data = self._serializer.loads(raw, max_age=self._max_age)
        except (BadSignature, SignatureExpired):
            return None
        username = data.get("u") if isinstance(data, dict) else None
        return str(username) if username else None


class AuthService:
    def __init__(self, db: Database, settings: Settings) -> None:
        self.db = db
        self.settings = settings
        self.codec = SessionCodec(settings.resolve_session_secret(), settings.session_max_age)

    async def has_user(self) -> bool:
        async with self.db.session() as session:
            return (await session.scalar(select(User).limit(1))) is not None

    async def set_password(self, username: str, password: str) -> None:
        async with self.db.session() as session:
            user = await session.scalar(select(User).where(User.username == username))
            if user is None:
                session.add(User(username=username, password_hash=hash_password(password)))
            else:
                user.password_hash = hash_password(password)
                user.failed_logins = 0
                user.locked_until = None

    async def authenticate(self, username: str, password: str) -> User | None:
        async with self.db.session() as session:
            user = await session.scalar(select(User).where(User.username == username))
            if user is None:
                # Hash anyway so a missing account and a wrong password take
                # comparable time.
                hash_password(password)
                return None

            now = datetime.now(UTC)
            if user.locked_until is not None and _aware(user.locked_until) > now:
                raise HTTPException(
                    status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="too many failed attempts; try again later",
                )

            if not verify_password(user.password_hash, password):
                user.failed_logins += 1
                if user.failed_logins >= MAX_FAILED_LOGINS:
                    user.locked_until = now + LOCKOUT
                    user.failed_logins = 0
                    log.warning("locking account %s after repeated failures", username)
                return None

            user.failed_logins = 0
            user.locked_until = None
            user.last_login_at = now
            return user

    async def create_api_token(self, name: str) -> str:
        token = generate_token()
        async with self.db.session() as session:
            session.add(ApiToken(name=name, token_hash=hash_token(token)))
        return token

    async def resolve_api_token(self, token: str) -> ApiToken | None:
        async with self.db.session() as session:
            record = await session.scalar(
                select(ApiToken).where(
                    ApiToken.token_hash == hash_token(token),
                    ApiToken.revoked.is_(False),
                )
            )
            if record is not None:
                record.last_used_at = datetime.now(UTC)
            return record


def _aware(value: datetime) -> datetime:
    """SQLite hands back naive datetimes even for timezone-aware columns."""
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


class Principal:
    """Who is making a request."""

    def __init__(self, name: str, kind: str) -> None:
        self.name = name
        self.kind = kind  # "session" | "token"

    def __str__(self) -> str:
        return f"{self.name} ({self.kind})"


async def _identify(request: Request) -> Principal | None:
    auth: AuthService = request.app.state.auth

    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        record = await auth.resolve_api_token(header[7:].strip())
        return Principal(record.name, "token") if record else None

    raw = request.cookies.get(SESSION_COOKIE)
    if raw:
        username = auth.codec.read(raw)
        if username:
            return Principal(username, "session")

    return None


async def current_principal(request: Request) -> Principal | None:
    return await _identify(request)


async def require_principal(request: Request) -> Principal:
    """Reject anonymous requests.

    Browser navigations get a redirect to the login page; anything else gets a
    401, so a scripted call never receives an HTML login form and mistakes it
    for success.
    """
    principal = await _identify(request)
    if principal is not None:
        return principal

    accepts_html = "text/html" in request.headers.get("accept", "")
    if accepts_html and request.method == "GET":
        raise HTTPException(
            status.HTTP_303_SEE_OTHER,
            headers={"Location": f"/login?next={request.url.path}"},
        )
    raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail="authentication required")


RequirePrincipal = Depends(require_principal)
