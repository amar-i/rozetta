"""Tests for network helper tools."""

from __future__ import annotations

import socket
import threading

import pytest

from rozetta.core.policy import Policy, current


@pytest.fixture(autouse=True)
def local_network():
    token = current.set(Policy(allow_network=True))
    yield
    current.reset(token)


def service(monkeypatch, handler):
    def connect(address, timeout):
        client, server = socket.socketpair()
        def serve():
            with server:
                server.sendall(b"ready\n")
                server.sendall(handler(server.recv(1024)))
        threading.Thread(target=serve, daemon=True).start()
        return client
    monkeypatch.setattr(socket, "create_connection", connect)


def test_tcp_connect_local_service(monkeypatch):
    from rozetta.tools.network import tcp_connect
    service(monkeypatch, lambda data: b"got:" + data)
    result = tcp_connect("localhost", 1234, send="hello", timeout=2)
    assert "ready" in result
    assert "got:hello" in result


def test_tcp_probe_local_service(monkeypatch):
    from rozetta.tools.network import tcp_probe
    service(monkeypatch, lambda data: b"picoCTF{local_test}" if data.strip() == b"flag" else b"nope")
    result = tcp_probe("localhost", 1234, candidates=["refrain", "flag"], timeout=2)
    assert "candidate: 'refrain'" in result
    assert "picoCTF{local_test}" in result


def test_fetch_url_rejects_unsupported_scheme():
    from rozetta.tools.network import fetch_url

    result = fetch_url("file:///etc/passwd")
    assert "Unsupported URL scheme" in result
