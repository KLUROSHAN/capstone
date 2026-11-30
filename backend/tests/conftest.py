"""
Shared test fixtures.

Every differential scan generates load and takes a few seconds. Scans started by
one test are stopped when that test ends, so tests neither pile load onto each
other nor run into the limit on simultaneous scans.
"""
from __future__ import annotations

import contextlib
import socket
import threading
import time

import pytest


@pytest.fixture(autouse=True)
def _stop_scans_after_each_test():
    yield
    from app.security.jobs import manager

    manager.stop_all(wait_seconds=10.0)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def serve(app):
    """Run an ASGI app on a free loopback port for the duration of a with-block."""
    import uvicorn

    port = free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        time.sleep(0.02)
    if not server.started:
        raise RuntimeError("test server did not start")
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(5)
