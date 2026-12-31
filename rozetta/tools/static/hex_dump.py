"""Hex dump and byte patching."""

from __future__ import annotations

import shutil
from pathlib import Path


def run(binary_path: str, offset: str = "0", length: int = 256, **kwargs) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    # Parse offset
    try:
        if isinstance(offset, str) and offset.startswith("0x"):
            off_int = int(offset, 16)
        elif isinstance(offset, str) and offset.lstrip("-").isdigit():
            off_int = int(offset)
        else:
            # Try as section name
            off_int = _section_offset(binary_path, offset)
    except ValueError:
        off_int = _section_offset(binary_path, offset)

    if shutil.which("xxd"):
        from rozetta.tools.executor import run_command_safe
        out = run_command_safe(
            ["xxd", "-g", "1", "-s", str(off_int), "-l", str(length), binary_path],
            timeout=10,
        )
        if out and "[ERROR]" not in out:
            return f"[xxd @ 0x{off_int:x}, {length} bytes]\n{out}"

    # Pure Python hex dump
    return _python_hex_dump(path, off_int, length)


def _section_offset(binary_path: str, section_name: str) -> int:
    try:
        import lief
        binary = lief.parse(binary_path)
        if binary:
            for s in binary.sections:
                if s.name == section_name or s.name.strip("\x00") == section_name:
                    return s.offset
    except Exception:
        pass
    return 0


def _python_hex_dump(path: Path, offset: int, length: int) -> str:
    data = path.read_bytes()
    chunk = data[offset:offset + length]
    lines = [f"[hex dump @ 0x{offset:08x}, {len(chunk)} bytes]"]

    for i in range(0, len(chunk), 16):
        row = chunk[i:i+16]
        hex_part = " ".join(f"{b:02x}" for b in row)
        ascii_part = "".join(chr(b) if 0x20 <= b <= 0x7e else "." for b in row)
        lines.append(f"  {offset+i:08x}:  {hex_part:<47}  {ascii_part}")

    return "\n".join(lines)


def patch_bytes(binary_path: str, offset: str, bytes: str, **kwargs) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    try:
        if isinstance(offset, str) and offset.startswith("0x"):
            off_int = int(offset, 16)
        else:
            off_int = int(str(offset), 0)
    except ValueError:
        return f"[ERROR] Invalid offset: {offset}"

    try:
        patch_data = bytes.replace(" ", "")
        patch_bytes_val = bytearray.fromhex(patch_data)
    except ValueError:
        return f"[ERROR] Invalid hex bytes: {bytes}"

    # Create patched copy
    from rozetta.utils.files import artifact
    patched_path = artifact (path.stem + "_patched" + path.suffix)
    data = bytearray(path.read_bytes())

    if off_int < 0 or off_int + len(patch_bytes_val) > len(data):
        return f"[ERROR] Patch extends beyond end of file (offset={off_int:#x}, size={len(patch_bytes_val)})"

    original = data[off_int:off_int + len(patch_bytes_val)]
    data[off_int:off_int + len(patch_bytes_val)] = patch_bytes_val
    patched_path.write_bytes(data)

    return (
        f"Patch applied:\n"
        f"  File: {patched_path}\n"
        f"  Offset: 0x{off_int:x}\n"
        f"  Original bytes: {original.hex()}\n"
        f"  New bytes:      {patch_bytes_val.hex()}\n"
        f"  Patched copy saved to: {patched_path}"
    )
