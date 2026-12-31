import pytest

from rozetta.tools.dynamic.emulate import run

pytest.importorskip("unicorn")


@pytest.mark.parametrize(
    "arch, code, registers",
    [
        ("x86_64", "4889f84883c005c3", {"rdi": 37}),  # mov rax, rdi; add rax, 5; ret
        ("arm64", "00140091c0035fd6", {"x0": 37}),  # add x0, x0, #5; ret
    ],
)
def test_function_returns(tmp_path, arch, code, registers):
    file = tmp_path / "code.bin"
    file.write_bytes(bytes.fromhex(code))
    out = run(str(file), "0x400000", arch=arch, registers=registers)
    assert "function returned" in out and "Return register: 0x2a" in out


def test_loop_is_bounded(tmp_path):
    file = tmp_path / "loop.bin"
    file.write_bytes(b"\xeb\xfe")
    out = run(str(file), "0x400000", max_instructions=50)
    assert "Instructions executed: 50" in out and "limit reached" in out


def test_bad_input(tmp_path):
    file = tmp_path / "code.bin"
    file.write_bytes(b"\xc3")
    assert "Invalid address" in run(str(file), "main")
    assert "not in the file" in run(str(file), "0x10")
    assert "Unknown register" in run(str(file), "0x400000", registers={"zz": 1})
