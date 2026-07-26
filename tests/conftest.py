from __future__ import annotations

import os
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import pytest

from configbot.config import Settings, get_settings
from configbot.db.session import Database, reset_database


@pytest.fixture(autouse=True)
def _isolated_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Settings]:
    """Point every test at a throwaway data_dir.

    Also blanks CONFIGBOT_CONFIG_FILE so a real /etc/configbot/config.toml on the
    machine running the suite cannot leak into test expectations.
    """
    for key in list(os.environ):
        if key.startswith("CONFIGBOT_"):
            monkeypatch.delenv(key, raising=False)

    monkeypatch.setenv("CONFIGBOT_CONFIG_FILE", str(tmp_path / "absent.toml"))
    monkeypatch.setenv("CONFIGBOT_DATA_DIR", str(tmp_path / "var"))

    get_settings.cache_clear()
    reset_database()
    settings = get_settings()
    settings.ensure_dirs()
    yield settings
    get_settings.cache_clear()
    reset_database()


@pytest.fixture
async def db(_isolated_settings: Settings) -> AsyncIterator[Database]:
    database = Database(_isolated_settings.database_url)
    await database.create_all()
    yield database
    await database.dispose()
