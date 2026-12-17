"""The built-in server bounds idle connections (red-team R3-S-3)."""
from __future__ import annotations

import socket
import threading
import time

import pytest

from shard_server import app as app_mod


def _ok(environ, start_response):
    start_response("200 OK", [("Content-Type", "text/plain"), ("Content-Length", "2")])
    return [b"ok"]


@pytest.fixture
def server(monkeypatch):
    monkeypatch.setattr(app_mod._QuietHandler, "timeout", 0.5)
    monkeypatch.setattr(app_mod._ThreadingWSGIServer, "max_connections", 2)
    httpd = app_mod.serve(_ok, "127.0.0.1", 0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd.server_address
    httpd.shutdown()
    httpd.server_close()


def _closed_within(sock: socket.socket, seconds: float) -> bool:
    sock.settimeout(seconds)
    try:
        return sock.recv(1) == b""
    except ConnectionResetError:
        return True
    except socket.timeout:
        return False


def test_a_silent_connection_is_closed_after_the_timeout(server):
    with socket.create_connection(server) as idle:
        assert _closed_within(idle, 5.0)


def test_a_body_that_never_arrives_does_not_hold_the_thread(server):
    with socket.create_connection(server) as slow:
        slow.sendall(b"POST /api/shard/v3/verify HTTP/1.0\r\nContent-Length: 16000\r\n\r\nx")
        slow.settimeout(5.0)
        reply = slow.recv(4096)
        assert reply == b"" or reply.startswith(b"HTTP/1.0 ")


def test_connections_past_the_cap_are_closed_at_once(server):
    held = [socket.create_connection(server) for _ in range(2)]
    try:
        time.sleep(0.1)
        with socket.create_connection(server) as extra:
            assert _closed_within(extra, 0.3)
    finally:
        for sock in held:
            sock.close()
    time.sleep(0.7)        # the held slots free up after their timeout
    with socket.create_connection(server) as later:
        later.sendall(b"GET / HTTP/1.0\r\n\r\n")
        later.settimeout(5.0)
        assert later.recv(64).startswith(b"HTTP/1.0 200")
