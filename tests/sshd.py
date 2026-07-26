"""Throwaway sshd containers standing in for managed hosts.

Integration tests run against a real Debian container over a real SSH connection,
because the parts of the connector most likely to break — the batched stat script,
SFTP posix_rename, the backup shell — are exactly the parts a mock cannot exercise.

Every test here is skipped when Docker is unavailable.
"""

from __future__ import annotations

import contextlib
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

IMAGE_TAG = "configbot-test-sshd:latest"
FIXTURE_DIR = Path(__file__).parent / "fixtures"
CONTAINER_PREFIX = "configbot-test-sshd-"


def docker_available() -> bool:
    """True only when a daemon is actually reachable.

    The exit code alone is not enough: with the daemon stopped, `docker info
    --format ...` still exits 0 and prints nothing to stdout, which would let the
    integration suite fail confusingly instead of skipping. Require real output.
    """
    if shutil.which("docker") is None:
        return False
    try:
        result = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0 and bool(result.stdout.strip())


requires_docker = pytest.mark.skipif(
    not docker_available(),
    reason="Docker is not running; start it and re-run with -m integration",
)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _run(*args: str, timeout: int = 300) -> str:
    result = subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=timeout, check=False
    )
    if result.returncode != 0:
        raise RuntimeError(f"docker {' '.join(args)} failed:\n{result.stderr}")
    return result.stdout


@dataclass
class SshdContainer:
    name: str
    port: int
    key_path: Path

    @property
    def address(self) -> str:
        return "127.0.0.1"

    def exec(self, *command: str) -> str:
        """Run a command inside the container, bypassing configbot entirely.

        Used to set up preconditions and to assert on real on-disk state rather
        than trusting the connector's own report.
        """
        return _run("exec", self.name, *command)

    def read(self, path: str) -> str:
        return self.exec("cat", path)

    def exists(self, path: str) -> bool:
        result = subprocess.run(
            ["docker", "exec", self.name, "test", "-e", path],
            capture_output=True,
            check=False,
        )
        return result.returncode == 0

    def stat_mode(self, path: str) -> str:
        return self.exec("stat", "-c", "%a", path).strip()

    def list_dir(self, path: str) -> list[str]:
        try:
            return sorted(self.exec("ls", "-1", path).split())
        except RuntimeError:
            return []


def build_image(keypair_dir: Path) -> None:
    """Build the test image with the generated public key baked in."""
    build_dir = keypair_dir / "context"
    build_dir.mkdir(exist_ok=True)
    shutil.copy(FIXTURE_DIR / "Dockerfile", build_dir / "Dockerfile")
    shutil.copy(keypair_dir / "id_ed25519.pub", build_dir / "authorized_keys")
    _run("build", "-q", "-t", IMAGE_TAG, str(build_dir))


def generate_keypair(directory: Path) -> Path:
    import asyncssh

    key = asyncssh.generate_private_key("ssh-ed25519")
    private = directory / "id_ed25519"
    private.write_bytes(key.export_private_key())
    (directory / "id_ed25519.pub").write_bytes(key.export_public_key())
    with contextlib.suppress(OSError):  # Windows has no POSIX modes
        private.chmod(0o600)
    return private


def start_container(name: str, port: int) -> None:
    _run(
        "run",
        "--rm",
        "-d",
        "--name",
        name,
        "-p",
        f"127.0.0.1:{port}:22",
        IMAGE_TAG,
    )


def wait_for_ssh(port: int, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    last: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                banner = sock.recv(64)
                if banner.startswith(b"SSH-"):
                    return
        except OSError as exc:
            last = exc
        time.sleep(0.4)
    raise RuntimeError(f"sshd on port {port} never became ready: {last}")


def stop_container(name: str) -> None:
    subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)
