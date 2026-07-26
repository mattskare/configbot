"""Application settings.

Resolution order (later wins): defaults -> config.toml -> CONFIGBOT_* env vars.

The config file is looked up at ``$CONFIGBOT_CONFIG_FILE``, else
``/etc/configbot/config.toml``, else ``./config.toml`` — so a dev checkout and an
LXC install use the same code path with no branching.
"""

from __future__ import annotations

import contextlib
import os
import secrets
import stat
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
    TomlConfigSettingsSource,
)

SecretBackend = Literal["env", "bitwarden"]


def _config_file() -> Path:
    if override := os.environ.get("CONFIGBOT_CONFIG_FILE"):
        return Path(override)
    system = Path("/etc/configbot/config.toml")
    if system.is_file():
        return system
    return Path("config.toml")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CONFIGBOT_", extra="ignore")

    # --- storage ------------------------------------------------------------
    data_dir: Path = Path("var")
    """Working state: sqlite db, the git checkout, the generated session key."""

    # --- source repo --------------------------------------------------------
    repo_url: str | None = None
    """Remote config repo. May be left unset for local-only CLI use."""
    repo_branch: str = "main"
    repo_ssh_key: Path | None = None
    """Deploy key for cloning. Must be mode 0600."""
    poll_interval: int = Field(default=60, ge=5)
    webhook_secret: SecretStr | None = None
    """Shared secret for HMAC-SHA256 verification of POST /api/webhook."""

    # --- secrets ------------------------------------------------------------
    secret_backend: SecretBackend = "env"  # noqa: S105 — a backend name, not a credential
    bws_access_token: SecretStr | None = None
    bws_organization_id: str | None = None
    """Required by the Secrets Manager API to list projects and secrets."""
    bws_state_file: Path | None = None
    secret_cache_ttl: int = Field(default=300, ge=0)

    # --- web ----------------------------------------------------------------
    bind_host: str = "127.0.0.1"
    bind_port: int = Field(default=8080, ge=1, le=65535)
    session_secret: SecretStr | None = None
    """Auto-generated into data_dir/session.key when unset."""
    session_max_age: int = Field(default=60 * 60 * 12, ge=60)
    cookie_secure: bool = False
    """Set true when served over HTTPS. Left false so plain-HTTP LAN use works."""

    # --- apply behaviour ----------------------------------------------------
    backup_retain: int = Field(default=5, ge=0)
    """How many .configbot-bak-* files to keep per managed path. 0 disables backups."""
    connect_timeout: int = Field(default=20, ge=1)
    action_timeout: int = Field(default=300, ge=1)

    known_hosts_file: Path | None = None
    """Defaults to data_dir/known_hosts."""
    strict_host_keys: bool = False
    """When false, an unknown host key is pinned on first use. When true, an
    unknown key is a hard failure — set this once every host is enrolled."""

    log_level: str = "INFO"

    @field_validator("data_dir", "repo_ssh_key", "bws_state_file", "known_hosts_file")
    @classmethod
    def _expand(cls, v: Path | None) -> Path | None:
        return v.expanduser() if v is not None else None

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        # Resolved here rather than in model_config so that CONFIGBOT_CONFIG_FILE
        # is honoured at instantiation time, not at import time.
        return (
            init_settings,
            env_settings,
            TomlConfigSettingsSource(settings_cls, toml_file=_config_file()),
            file_secret_settings,
        )

    # --- derived ------------------------------------------------------------
    @property
    def db_path(self) -> Path:
        return self.data_dir / "configbot.db"

    @property
    def database_url(self) -> str:
        return f"sqlite+aiosqlite:///{self.db_path.as_posix()}"

    @property
    def checkout_dir(self) -> Path:
        return self.data_dir / "checkout"

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)

    def resolve_session_secret(self) -> str:
        """Return the session signing key, generating and persisting one if needed.

        Rotating this key invalidates every existing session, which is why it is
        persisted rather than regenerated per process.
        """
        if self.session_secret is not None:
            return self.session_secret.get_secret_value()

        self.ensure_dirs()
        key_file = self.data_dir / "session.key"
        if key_file.is_file():
            return key_file.read_text(encoding="utf-8").strip()

        key = secrets.token_urlsafe(48)
        key_file.write_text(key, encoding="utf-8")
        _restrict(key_file)
        return key


def _restrict(path: Path) -> None:
    """Best-effort 0600. Silently skipped on Windows, which has no POSIX modes."""
    with contextlib.suppress(OSError, NotImplementedError):
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
