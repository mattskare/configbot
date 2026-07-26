from __future__ import annotations

from pathlib import Path

import pytest

from configbot.config import Settings, get_settings


def test_defaults_are_usable_without_any_config(_isolated_settings: Settings) -> None:
    s = _isolated_settings
    assert s.secret_backend == "env"
    assert s.repo_url is None
    assert s.poll_interval == 60
    assert s.database_url.startswith("sqlite+aiosqlite:///")


def test_env_overrides_win(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CONFIGBOT_POLL_INTERVAL", "15")
    monkeypatch.setenv("CONFIGBOT_REPO_BRANCH", "trunk")
    get_settings.cache_clear()

    s = get_settings()
    assert s.poll_interval == 15
    assert s.repo_branch == "trunk"


def test_toml_is_read_when_present(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = tmp_path / "config.toml"
    cfg.write_text('repo_url = "git@example.com:me/homelab.git"\nbind_port = 9000\n')
    monkeypatch.setenv("CONFIGBOT_CONFIG_FILE", str(cfg))
    get_settings.cache_clear()

    s = get_settings()
    assert s.repo_url == "git@example.com:me/homelab.git"
    assert s.bind_port == 9000


def test_poll_interval_floor_is_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CONFIGBOT_POLL_INTERVAL", "1")
    get_settings.cache_clear()
    with pytest.raises(ValueError, match="poll_interval"):
        get_settings()


def test_session_secret_is_generated_once_and_reused(_isolated_settings: Settings) -> None:
    first = _isolated_settings.resolve_session_secret()
    second = _isolated_settings.resolve_session_secret()

    assert first == second, "rotating this key would log the user out on every restart"
    assert len(first) >= 32
    assert (_isolated_settings.data_dir / "session.key").is_file()
