"""Start two instances, run ``pufferblow/tests/federation_test/`` against them, stop them.

Needs a PostgreSQL server where it may create databases; it drops and recreates ``pufferblow_fedtest_a`` and
``pufferblow_fedtest_b``. Point ``FEDERATION_TEST_POSTGRES`` at it, then:

    poetry run python scripts/run_federation_test.py

The instances listen on 127.0.0.1:7001 and :7002. Exits non-zero if a check fails, after printing the server logs.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import httpx
import psycopg

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "pufferblow" / "tests" / "federation_test"
POSTGRES = os.environ.get(
    "FEDERATION_TEST_POSTGRES",
    "postgresql://postgres:postgres@127.0.0.1:5432/postgres",
)
#: name, port, and a memcached port of its own: the two must never share a cache
INSTANCES = (("a", 7001, 11311), ("b", 7002, 11312))


def recreate_database(name: str) -> str:
    with psycopg.connect(POSTGRES, autocommit=True) as connection:
        connection.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")
        connection.execute(f"CREATE DATABASE {name}")
    parts = urlsplit(POSTGRES)
    return urlunsplit(("postgresql+psycopg", parts.netloc, f"/{name}", "", ""))


def environment(name: str, port: int, memcached: int, home: Path) -> dict[str, str]:
    return {
        **os.environ,
        "PUFFERBLOW_DATABASE_URI": recreate_database(f"pufferblow_fedtest_{name}"),
        "PUFFERBLOW_HOME": str(home),
        "PUFFERBLOW_API_HOST": "127.0.0.1",
        "PUFFERBLOW_API_PORT": str(port),
        "PUFFERBLOW_MEMCACHE_HOST": "127.0.0.1",
        "PUFFERBLOW_MEMCACHE_PORT": str(memcached),
        "PUFFERBLOW_WORKERS": "1",
        "PUFFERBLOW_ALLOW_PRIVATE_FEDERATION": "1",
        "FEDERATION_TEST_SERVER_NAME": f"Fed {name}",
        "FEDERATION_TEST_ADMIN_USERNAME": f"fed_admin_{name}",
    }


def wait_until_up(port: int, server: subprocess.Popen) -> None:
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        if server.poll() is not None:
            raise RuntimeError(f"the server on port {port} stopped")
        try:
            if httpx.get(f"http://127.0.0.1:{port}/healthz", timeout=2).is_success:
                return
        except httpx.HTTPError:
            pass
        time.sleep(1)
    raise RuntimeError(f"the server on port {port} did not come up")


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="pufferblow-fedtest-"))
    servers: list[tuple[int, subprocess.Popen, Path]] = []
    status = 1
    try:
        for name, port, memcached in INSTANCES:
            env = environment(name, port, memcached, work / name)
            subprocess.run(
                [sys.executable, str(HARNESS / "bootstrap_instance.py")],
                cwd=ROOT,
                env=env,
                check=True,
                timeout=300,
            )
            log = work / f"serve-{name}.log"
            with log.open("w") as output:
                server = subprocess.Popen(
                    ["pufferblow", "serve"],
                    cwd=ROOT,
                    env=env,
                    stdout=output,
                    stderr=subprocess.STDOUT,
                )
            servers.append((port, server, log))
        for port, server, _ in servers:
            wait_until_up(port, server)
        status = subprocess.run(
            [sys.executable, str(HARNESS / "run_all.py")], cwd=ROOT, timeout=600
        ).returncode
    finally:
        for _, server, _ in servers:
            server.terminate()
        for _, server, log in servers:
            try:
                server.wait(timeout=30)
            except subprocess.TimeoutExpired:
                server.kill()
            if status != 0:
                print(f"\n----- last lines of {log.name} -----")
                print("\n".join(log.read_text(errors="replace").splitlines()[-200:]))
    return status


if __name__ == "__main__":
    sys.exit(main())
