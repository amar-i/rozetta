"""Tests for tool implementations."""

from __future__ import annotations

import struct

import pytest


@pytest.fixture
def elf_binary(tmp_path):
    """Create a minimal valid ELF binary for testing."""
    # Minimal ELF64 header (64 bytes) + empty program
    elf = bytearray(64)
    # Magic
    elf[0:4] = b"\x7fELF"
    elf[4] = 2   # 64-bit
    elf[5] = 1   # little endian
    elf[6] = 1   # ELF version 1
    elf[7] = 0   # Linux
    # e_type = ET_EXEC
    struct.pack_into("<H", elf, 0x10, 2)
    # e_machine = EM_X86_64
    struct.pack_into("<H", elf, 0x12, 0x3e)
    # e_version = 1
    struct.pack_into("<I", elf, 0x14, 1)

    p = tmp_path / "test.elf"
    p.write_bytes(bytes(elf))
    return str(p)


@pytest.fixture
def pe_binary(tmp_path):
    """Create a minimal valid PE binary for testing."""
    # DOS stub + PE header
    data = bytearray(512)
    data[0:2] = b"MZ"
    # PE offset at 0x3c
    struct.pack_into("<I", data, 0x3c, 0x40)
    # PE signature
    data[0x40:0x44] = b"PE\x00\x00"
    # Machine: x86_64
    struct.pack_into("<H", data, 0x44, 0x8664)
    # Number of sections
    struct.pack_into("<H", data, 0x46, 0)
    # Size of optional header
    struct.pack_into("<H", data, 0x54, 0)

    p = tmp_path / "test.exe"
    p.write_bytes(bytes(data))
    return str(p)


def test_file_info_elf(elf_binary):
    from rozetta.tools.static.file_info import run
    result = run(elf_binary)
    assert "ELF" in result or "64-bit" in result or "elf" in result.lower()


def test_file_info_pe(pe_binary):
    from rozetta.tools.static.file_info import run
    result = run(pe_binary)
    assert "PE" in result or "MZ" in result or "Windows" in result


def test_strings_extract(tmp_path):
    from rozetta.tools.static.strings_tool import run
    # Create file with known strings
    data = b"\x00\x00" + b"HELLO_WORLD_12345678" + b"\x00\x00" + b"FLAG{test}" + b"\x00"
    p = tmp_path / "test.bin"
    p.write_bytes(data)
    result = run(str(p), min_length=6)
    assert "HELLO_WORLD" in result or "FLAG" in result


def test_hex_dump(tmp_path):
    from rozetta.tools.static.hex_dump import run
    data = bytes(range(32))
    p = tmp_path / "test.bin"
    p.write_bytes(data)
    result = run(str(p), offset="0", length=32)
    assert "00 01 02" in result or "0x00000000" in result


def test_entropy_analyze(tmp_path):
    from rozetta.tools.binary_parsers.entropy import _compute_overall_entropy, run
    # All same bytes = 0 entropy
    p = tmp_path / "zeros.bin"
    p.write_bytes(b"\x00" * 100)
    result = run(str(p))
    assert "entropy" in result.lower()

    # Verify entropy math
    assert abs(_compute_overall_entropy(b"\x00" * 100) - 0.0) < 0.001
    # Random-looking data should have high entropy
    data = bytes(i % 256 for i in range(256))
    ent = _compute_overall_entropy(data)
    assert ent > 7.9  # Uniform distribution = max entropy


def test_search_bytes(tmp_path):
    from rozetta.tools.static.search import run
    data = b"\x00" * 100 + b"\x41\x42\x43\x44" + b"\x00" * 100
    p = tmp_path / "test.bin"
    p.write_bytes(data)
    result = run(str(p), pattern="41424344")
    assert "0x" in result or "found" in result.lower() or "41424344" in result.lower()


def test_search_crypto(tmp_path):
    from rozetta.tools.static.search import search_crypto
    # Embed AES S-box start bytes
    aes_start = bytes([0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5])
    data = b"\x00" * 50 + aes_start + b"\x00" * 50
    p = tmp_path / "test.bin"
    p.write_bytes(data)
    result = search_crypto(str(p))
    assert "AES" in result


def test_python_runner(tmp_path, sandbox_available):
    from rozetta.tools.scripting.python_runner import run

    # Create a dummy binary
    p = tmp_path / "dummy.bin"
    p.write_bytes(b"FLAG{test}")

    code = "print('hello from script')\nprint(f'binary size: {len(read_binary())}')"
    result = run(str(p), code=code, description="test script")
    assert "hello from script" in result
    assert "binary size: 10" in result


def test_python_runner_error(tmp_path, sandbox_available):
    from rozetta.tools.scripting.python_runner import run
    p = tmp_path / "dummy.bin"
    p.write_bytes(b"test")
    result = run(str(p), code="raise ValueError('test error')")
    assert "Error" in result or "error" in result.lower()


def test_patch_bytes(tmp_path):
    from rozetta.tools.static.hex_dump import patch_bytes
    data = b"\x00\x01\x02\x03\x04\x05"
    p = tmp_path / "test.bin"
    p.write_bytes(data)
    result = patch_bytes(str(p), offset="0x02", bytes="AABB")
    assert "Patch applied" in result or "patched" in result.lower()

    from pathlib import Path
    patched = Path(result.split("Patched copy saved to: ")[1])
    assert patched.read_bytes()[2:4] == b"\xaa\xbb"
    assert p.read_bytes() == data


def test_yara_scan(tmp_path):
    from rozetta.tools.static.yara_scan import run
    data = b"UPX0\x00UPX1\x00" + b"\x00" * 100
    p = tmp_path / "test.bin"
    p.write_bytes(data)
    result = run(str(p))
    # Should detect UPX or report no matches
    assert "UPX" in result or "match" in result.lower() or "no matches" in result.lower()


def test_check_packer_upx(tmp_path):
    from rozetta.tools.static.yara_scan import check_packer
    data = b"UPX0\x00" + b"UPX1\x00" + b"\x00" * 100
    p = tmp_path / "packed.bin"
    p.write_bytes(data)
    result = check_packer(str(p))
    assert "UPX" in result or "packer" in result.lower()


def test_tool_not_found():
    from rozetta.tools.registry import execute_tool
    result = execute_tool("nonexistent_tool", {}, "/dev/null")
    assert "[ERROR]" in result


def test_file_not_found():
    from rozetta.tools.static.file_info import run
    result = run("/nonexistent/path/binary")
    assert "[ERROR]" in result or "not found" in result.lower()


def test_search_counts_only_real_matches(tmp_path):
    from rozetta.tools.static.search import run, search_crypto

    file = tmp_path / "data"
    file.write_bytes(b"..FLAG{a}..FLAG{b}" + bytes.fromhex("b979379e"))
    assert "Found 2 matches" in run(str(file), "/FLAG{/")
    assert "0x00000002" in run(str(file), "464c4147")
    assert "Found" not in run(str(file), "7174")
    assert "Invalid hex" in run(str(file), "main")
    assert "TEA" in search_crypto(str(file))
