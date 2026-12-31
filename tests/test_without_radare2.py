"""Every tool must still work, or say what is missing, when radare2 is not installed."""

import re
import shutil
import sys

import pytest

from rozetta.tools import boxed
from rozetta.tools.registry import execute_tool

ARGUMENTS = {
    "disassemble": {"target": "entry"},
    "decompile": {"function": "main"},
    "search_bytes": {"pattern": "/usage/"},
    "xrefs_to": {"target": "main"},
    "xrefs_from": {"target": "main"},
    "r2_command": {"command": "i"},
    "emulate_function": {"address": "0x0"},
}
BUG = re.compile(r"lief error|has no attribute|Tool \w+ failed|Traceback|argument error|not subscriptable")


@pytest.mark.parametrize("name", sorted(boxed.BOXED))
def test_tool(name, tmp_path, sandbox_available, monkeypatch):
    monkeypatch.setattr("rozetta.utils.sandbox.PATH", "/usr/bin:/bin")
    if shutil.which("r2", path="/usr/bin:/bin"):
        pytest.skip("radare2 is part of this system")
    target = tmp_path / "ls"
    shutil.copyfile("/bin/ls", target)
    out = execute_tool(name, ARGUMENTS.get(name, {}), str(target))
    assert out.strip() and not BUG.search(out), out[:1500]


def test_disassembly_uses_the_right_processor(tmp_path, sandbox_available, monkeypatch):
    monkeypatch.setattr("rozetta.utils.sandbox.PATH", "/usr/bin:/bin")
    target = tmp_path / "ls"
    shutil.copyfile("/bin/ls", target)
    out = execute_tool("disassemble", {"target": "entry"}, str(target))
    import platform

    expected = "arm64" if platform.machine() in {"arm64", "aarch64"} else "x86_64"
    if sys.platform == "linux":
        assert expected in out
    assert "0x" in out and "No instructions" not in out


def test_strings_are_found(tmp_path, sandbox_available, monkeypatch):
    monkeypatch.setattr("rozetta.utils.sandbox.PATH", "/usr/bin:/bin")
    target = tmp_path / "data"
    target.write_bytes(b"\x00first-string\x00\x01second-string\x00")
    out = execute_tool("strings_extract", {}, str(target))
    assert "first-string" in out and "second-string" in out
