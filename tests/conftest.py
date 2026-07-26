from __future__ import annotations

import os
import textwrap
from collections.abc import AsyncIterator, Callable, Iterator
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


EXAMPLE_REPO = Path(__file__).resolve().parents[1] / "examples" / "config-repo"


@pytest.fixture
def example_repo() -> Path:
    """The shipped example repo — the canonical 'valid input' for the suite."""
    assert EXAMPLE_REPO.is_dir(), "examples/config-repo is missing"
    return EXAMPLE_REPO


@pytest.fixture
def make_repo(tmp_path: Path) -> Callable[[dict[str, str]], Path]:
    """Build a config repo from a {relative_path: content} mapping."""

    def _make(files: dict[str, str]) -> Path:
        root = tmp_path / "repo"
        for rel, content in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(textwrap.dedent(content).lstrip("\n"), encoding="utf-8")
        return root

    return _make


MINIMAL_HOSTS = """
hosts:
  - id: h1
    address: 10.0.0.1
    allowed_paths: [/opt/stacks]
    tags: [prod]
"""


@pytest.fixture
async def db(_isolated_settings: Settings) -> AsyncIterator[Database]:
    database = Database(_isolated_settings.database_url)
    await database.create_all()
    yield database
    await database.dispose()
