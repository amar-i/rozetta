import io
import os
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from electron.backend import db, server
from rozetta.core.policy import Policy, current
from rozetta.core.session import Session
from rozetta.tools.registry import execute_tool
from rozetta.tools.scripting.python_runner import run_scratch
from rozetta.utils.archives import extract
from rozetta.utils.files import LIMIT, home, safe_name
from rozetta.utils.sandbox import execute


def test_token(monkeypatch):
    monkeypatch.setattr(server, "TOKEN", "")
    with pytest.raises(RuntimeError, match="ROZETTA_TOKEN"), TestClient(server.app):
        pass
    monkeypatch.setattr(server, "TOKEN", "correct")
    with TestClient(server.app, base_url="http://127.0.0.1:7432") as client:
        assert client.get("/health").status_code == 200
        assert client.get("/sessions").status_code == 401
        client.headers["X-Rozetta-Token"] = "wrong"
        assert client.get("/sessions").status_code == 401
        client.headers["X-Rozetta-Token"] = "correct"
        assert client.get("/sessions", headers={"Host": "localhost:7432"}).status_code == 400
        assert client.get("/sessions", headers={"Origin": "https://example.org"}).status_code == 403
        response = client.get("/sessions", headers={"Origin": "null"})
        assert response.status_code == 200
        assert response.headers["access-control-allow-origin"] == "null"
        assert "ROZETTA_TOKEN" not in os.environ


@pytest.mark.asyncio
async def test_modes_and_upload():
    await db.init_db()
    sid = (await db.create_session())["id"]
    await db.permissions(sid, True, False)
    assert (await db.get_session(sid))["allow_run_target"]
    item = await db.save_file(sid, "../a\\bad\x00\n.txt", b"x")
    assert item["filename"] == "bad.txt"
    assert Path(item["path"]).parent == db.FILES_DIR / sid
    assert safe_name("..") == "file"
    with pytest.raises(ValueError):
        await db.save_file(sid, "huge", bytes(LIMIT + 1))
    log = Session(sid, "demo", "goal", "provider", "model").save(str(home() / "attempts"))
    assert stat.S_IMODE(home().stat().st_mode) == 0o700
    for file in (db.DB_PATH, Path(log)):
        assert stat.S_IMODE(file.stat().st_mode) == 0o600
    await db.add_usage(sid, 1, 2, None)
    assert (await db.get_session(sid))["cost"] is None


@pytest.mark.parametrize(
    "tool",
    [
        "run_binary",
        "ltrace_trace",
        "strace_trace",
        "debugger",
        "r2_debug",
        "wine",
        "ssh_exec",
        "tcp_connect",
        "tcp_probe",
        "fetch_url",
    ],
)
def test_permissions(tool):
    assert "--allow-" in execute_tool(tool, {}, "missing")


def test_runner_gate():
    for cmd in [["wine"], ["strace"], ["r2", "-d"]]:
        with pytest.raises(PermissionError, match="allow-run"):
            execute(cmd)


@pytest.mark.parametrize("kind", ["tar", "zip"])
def test_members(tmp_path, kind):
    file = tmp_path / ("test." + kind)
    names = ["../escape", "/absolute", "C:\\drive", "link", "device", "bomb", "ok"]
    with zipfile.ZipFile(file, "w") if kind == "zip" else tarfile.open(file, "w:gz") as archive:
        for name in names:
            data = bytes(2_000_000) if name == "bomb" else b"hello"
            if kind == "zip":
                info = zipfile.ZipInfo(name)
                if name in ("link", "device"):
                    info.external_attr = (stat.S_IFLNK if name == "link" else stat.S_IFCHR) << 16
                archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)
            else:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                if name in ("link", "device"):
                    info.type = tarfile.SYMTYPE if name == "link" else tarfile.CHRTYPE
                    info.linkname = "../escape"
                    info.size = 0
                archive.addfile(info, io.BytesIO(data))
    notes = []
    assert [p.read_bytes() for p in extract(file, notes.append)] == [b"hello"]
    assert len(notes) == 6
    assert not (tmp_path / "escape").exists()


def test_script_env(monkeypatch, sandbox_available):
    monkeypatch.setenv("OPENAI_API_KEY", "not-for-child")
    monkeypatch.setenv("ROZETTA_TOKEN", "not-for-child")
    out = run_scratch("print(os.getcwd()==os.getenv('HOME'), sorted(os.environ))")
    assert "True" in out and "API_KEY" not in out and "TOKEN" not in out


@pytest.mark.parametrize("operation", ["write", "read", "network", "open"])
def test_denials(operation, tmp_path, sandbox_available):
    secret = Path.home() / "test-private"
    secret.write_text("hidden-content")
    outside = tmp_path / "outside"
    actions = {
        "write": f"Path({str(outside)!r}).write_text('bad')",
        "read": f"Path({str(secret)!r}).read_text()",
        "network": "import socket; socket.socket().bind(('0.0.0.0',0))",
        "open": "import subprocess; subprocess.run(['/usr/bin/open','.'], check=True)",
    }
    if operation == "network" and sys.platform == "linux":
        actions[operation] = "import socket; socket.socket().connect(('192.0.2.1', 1))"
    code = f"""import subprocess
try:
    {actions[operation]}
except (OSError, subprocess.CalledProcessError):
    print('denied')
else:
    print('allowed')
"""
    assert run_scratch(code).strip().splitlines()[-1] == "denied"
    assert not outside.exists()


def test_session_stream(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    from rozetta.core.providers import LLMProvider, ProviderType

    monkeypatch.setattr(server, "TOKEN", "correct")
    client = MagicMock()
    monkeypatch.setattr("anthropic.Anthropic", lambda **kw: client)
    create = client.beta.messages.create
    create.return_value = SimpleNamespace(
        content=[{"type": "text", "text": "ok"}],
        stop_reason="end_turn",
        usage=SimpleNamespace(input_tokens=10, output_tokens=5),
    )
    monkeypatch.setattr(
        "rozetta.core.providers.create_provider",
        lambda *a, **kw: LLMProvider(ProviderType.ANTHROPIC, api_key="fake"),
    )
    with TestClient(server.app, base_url="http://127.0.0.1:7432") as api:
        api.headers["X-Rozetta-Token"] = "correct"
        sid = api.post("/sessions", json={"provider": "anthropic"}).json()["id"]
        path = "/sessions/" + sid
        for value in ("false", "true"):
            response = api.post(path + "/message", data={"text": "hello", "allow_network": value})
            assert '"type": "usage"' in response.text
        session = api.get(path).json()
        assert session["tokens_in"] == 20 and session["tokens_out"] == 10
        assert session["allow_network"] and not session["allow_run_target"]
        first, second = [c.kwargs for c in create.call_args_list]
        assert first["system"] == second["system"] and first["tools"] == second["tools"]
        assert "Network allowed: False" in second["messages"][0]["content"]
        assert "Network allowed: True" in second["messages"][2]["content"]


def test_missing_sandbox(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.delenv("ROZETTA_CONTAINER", raising=False)
    monkeypatch.setattr("shutil.which", lambda *a, **kw: None)
    from rozetta.utils.sandbox import confined

    with pytest.raises(OSError, match="Sandbox unavailable"):
        confined(["true"], "/work", False, False)


def test_mac_profile_parameters(monkeypatch):
    from rozetta.utils.sandbox import confined

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(Path, "is_file", lambda self: True)
    path = '/tmp/a"b'
    args = confined(["true"], path, False, False)
    assert "WORK=" + path in args
    profile = args[args.index("-p") + 1]
    assert path not in profile and "network-outbound" not in profile


def test_prune_openai():
    from rozetta.core.agent import _prune_messages

    messages = [
        {"role": "user", "content": "a"},
        {"role": "assistant", "content": "old" * 20},
        {"role": "assistant", "tool_calls": [{"id": "id"}]},
        {"role": "tool", "tool_call_id": "id", "content": "x"},
    ]
    assert _prune_messages(messages, 10) == [messages[0], *messages[2:]]


def test_archive_count_and_total(tmp_path):
    file = tmp_path / "count.zip"
    with zipfile.ZipFile(file, "w") as archive:
        for index in range(3):
            archive.writestr(str(index), b"hello")
    for budget in ({"files": 1, "bytes": 100}, {"files": 10, "bytes": 5}):
        notes = []
        assert len(list(extract(file, notes.append, budget))) == 1
        assert notes


def test_cors_preflight(monkeypatch):
    monkeypatch.setattr(server, "TOKEN", "correct")
    with TestClient(server.app, base_url="http://127.0.0.1:7432") as api:
        response = api.options(
            "/sessions",
            headers={
                "Origin": "null",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "X-Rozetta-Token",
            },
        )
        assert response.status_code == 200
        assert response.headers["access-control-allow-origin"] == "null"


def test_log_redaction(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "private-value")
    log = Session("test", "file", "private-value", "provider", "model").save(str(tmp_path))
    assert "private-value" not in Path(log).read_text()


def test_output_limit(sandbox_available):
    from rozetta.utils.sandbox import CAP

    out = run_scratch("print('x' * 1000000)")
    assert "[Output capped]" in out and len(out) < CAP + 100


def test_script_timeout(sandbox_available):
    out = run_scratch("import time; time.sleep(10)", timeout=1)
    assert "timed out" in out


def test_network_permission_opens_only_the_network(sandbox_available, tmp_path):
    secret = tmp_path / "secret"
    secret.write_text("hidden-content")
    with socket.create_server(("127.0.0.1", 0)) as server_socket:
        port = server_socket.getsockname()[1]
        code = f"import socket; socket.create_connection(('127.0.0.1', {port}), 3); print('connected')"
        assert "connected" not in run_scratch(code)
        token = current.set(Policy(allow_network=True))
        try:
            assert run_scratch(code).strip().endswith("connected")
            assert "hidden-content" not in run_scratch(f"print(open({str(secret)!r}).read())")
        finally:
            current.reset(token)


def test_run_permission_executes_a_copy(sandbox_available, tmp_path):
    from rozetta.tools.dynamic.run_binary import run

    if not shutil.which("cc"):
        pytest.skip("Needs a C compiler")
    source = tmp_path / "main.c"
    source.write_text('#include <stdio.h>\nint main(int c, char **v) { puts(v[1]); }')
    target = tmp_path / "target"
    if subprocess.run(["cc", source, "-o", target], capture_output=True).returncode:
        pytest.skip("The C compiler does not work here")
    target.chmod(0o600)
    token = current.set(Policy(allow_run_target=True))
    try:
        assert "hello" in run(str(target), args=["hello"])
    finally:
        current.reset(token)
    assert target.stat().st_mode & 0o777 == 0o600


def test_latest_binary(tmp_path):
    old, new, text = tmp_path / "old", tmp_path / "new", tmp_path / "note.txt"
    old.write_bytes(b"\x7fELF\x00")
    new.write_bytes(b"MZ\x00")
    text.write_text("hello")
    files = [{"path": str(p)} for p in (old, new, text)]
    assert server._latest_binary(files) == str(new)
    assert server._latest_binary(files[2:]) is None
