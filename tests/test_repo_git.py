from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from configbot.repo.git import GitError, GitRepo

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        env={
            "GIT_AUTHOR_NAME": "test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
            "GIT_CONFIG_NOSYSTEM": "1",
            "HOME": str(cwd),
            "PATH": "/usr/bin:/bin:/usr/local/bin",
        },
    )


@pytest.fixture
def origin(tmp_path: Path) -> Path:
    """A real local git repo to act as the remote."""
    root = tmp_path / "origin"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    (root / "README.md").write_text("v1\n")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "first commit")
    return root


def commit_to(origin: Path, name: str, content: str, message: str) -> None:
    (origin / name).write_text(content)
    _git(origin, "add", "-A")
    _git(origin, "commit", "-q", "-m", message)


async def test_sync_clones_then_fast_forwards(origin: Path, tmp_path: Path) -> None:
    repo = GitRepo(tmp_path / "checkout", url=str(origin), branch="main")
    assert not repo.is_cloned

    first = await repo.sync()
    assert repo.is_cloned
    assert first.subject == "first commit"
    assert (repo.path / "README.md").read_text() == "v1\n"

    commit_to(origin, "README.md", "v2\n", "second commit")
    second = await repo.sync()

    assert second.sha != first.sha
    assert second.subject == "second commit"
    assert (repo.path / "README.md").read_text() == "v2\n"


async def test_has_new_commits_tracks_the_remote(origin: Path, tmp_path: Path) -> None:
    repo = GitRepo(tmp_path / "checkout", url=str(origin), branch="main")
    await repo.sync()
    assert await repo.has_new_commits() is False

    commit_to(origin, "extra.txt", "hi\n", "add extra")
    assert await repo.has_new_commits() is True


async def test_sync_discards_local_edits_and_untracked_files(origin: Path, tmp_path: Path) -> None:
    """The checkout is configbot-owned and disposable.

    Untracked cleanup specifically matters: a template deleted upstream must not
    linger in the checkout and keep being applied to hosts.
    """
    repo = GitRepo(tmp_path / "checkout", url=str(origin), branch="main")
    await repo.sync()

    (repo.path / "README.md").write_text("locally tampered\n")
    (repo.path / "stray.j2").write_text("left over from a deleted bundle\n")

    await repo.sync()

    assert (repo.path / "README.md").read_text() == "v1\n"
    assert not (repo.path / "stray.j2").exists()


async def test_re_clones_when_the_remote_url_changes(origin: Path, tmp_path: Path) -> None:
    repo = GitRepo(tmp_path / "checkout", url=str(origin), branch="main")
    await repo.sync()

    other = tmp_path / "other"
    other.mkdir()
    _git(other, "init", "-q", "-b", "main")
    (other / "DIFFERENT.md").write_text("elsewhere\n")
    _git(other, "add", "-A")
    _git(other, "commit", "-q", "-m", "different repo")

    moved = GitRepo(tmp_path / "checkout", url=str(other), branch="main")
    await moved.sync()

    assert (moved.path / "DIFFERENT.md").is_file()
    assert not (moved.path / "README.md").exists()


async def test_missing_branch_is_a_clean_error(origin: Path, tmp_path: Path) -> None:
    repo = GitRepo(tmp_path / "checkout", url=str(origin), branch="nonexistent")
    with pytest.raises(GitError):
        await repo.sync()


async def test_clone_without_url_is_a_clean_error(tmp_path: Path) -> None:
    repo = GitRepo(tmp_path / "checkout")
    with pytest.raises(GitError, match="no repo_url"):
        await repo.sync()


async def test_synced_checkout_loads_as_an_inventory(
    origin: Path, tmp_path: Path, example_repo: Path
) -> None:
    """End-to-end for M2: a real repo round-trips into a validated Inventory."""
    from configbot.repo import load_inventory

    shutil.copytree(example_repo, origin, dirs_exist_ok=True)
    _git(origin, "add", "-A")
    _git(origin, "commit", "-q", "-m", "add config")

    repo = GitRepo(tmp_path / "checkout", url=str(origin), branch="main")
    await repo.sync()

    inventory = load_inventory(repo.path)
    assert len(inventory.targets()) == 3
