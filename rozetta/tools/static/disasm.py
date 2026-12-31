"""Disassembly and decompilation via radare2."""

from __future__ import annotations

import shutil
from pathlib import Path


def run(binary_path: str, target: str = "main", num_instructions: int = 80, context: str = "", **kwargs) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    # Try r2 first
    if shutil.which("r2"):
        return _r2_disasm(binary_path, target, num_instructions)

    # Fall back to capstone
    return _capstone_disasm(binary_path, target, num_instructions)


def _r2_disasm(binary_path: str, target: str, num_instructions: int) -> str:
    from rozetta.tools.executor import run_command_safe

    # Determine if target is an address or function name
    if target.startswith("0x") or target.startswith("0X"):
        seek_cmd = f"s {target}"
        disasm_cmd = f"pd {num_instructions}"
    else:
        seek_cmd = f"s {target}"
        disasm_cmd = "pdf"

    # Run analysis + seek + disassemble
    r2_cmds = f"aaa;{seek_cmd};{disasm_cmd}"
    result = run_command_safe(
        ["r2", "-q", "-c", r2_cmds, binary_path],
        timeout=60,
    )

    if "[ERROR]" in result or not result.strip():
        # Try without full analysis for speed
        r2_cmds = f"{seek_cmd};{disasm_cmd}"
        result = run_command_safe(
            ["r2", "-q", "-c", r2_cmds, binary_path],
            timeout=30,
        )

    return result or "[No output from disassembler]"


def _capstone_disasm(binary_path: str, target: str, num_instructions: int) -> str:
    """Pure Python disassembly via capstone."""
    try:
        import capstone
    except ImportError:
        return "[ERROR] Neither radare2 nor capstone is available"

    path = Path(binary_path)
    data = path.read_bytes()

    # Detect arch from magic bytes
    if data[:2] == b"MZ":
        # PE - try to find entry point
        import struct
        pe_off = struct.unpack_from("<I", data, 0x3c)[0]
        if pe_off + 6 < len(data) and data[pe_off:pe_off+4] == b"PE\x00\x00":
            machine = struct.unpack_from("<H", data, pe_off + 4)[0]
            if machine == 0x8664:
                md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            else:
                md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
            ep_rva = struct.unpack_from("<I", data, pe_off + 0x28)[0]
            # Approximate: find code section
            start_offset = ep_rva  # simplified
        else:
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
            start_offset = 0
    elif data[:4] == b"\x7fELF":
        if data[4] == 2:  # 64-bit
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        else:
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        start_offset = 0x1000  # rough guess
    else:
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        start_offset = 0

    md.detail = False
    code = data[start_offset:start_offset + num_instructions * 15]

    lines = [f"[capstone disassembly from offset 0x{start_offset:x}]"]
    count = 0
    for insn in md.disasm(code, start_offset):
        lines.append(f"  0x{insn.address:08x}:  {insn.mnemonic:<10} {insn.op_str}")
        count += 1
        if count >= num_instructions:
            break

    if not count:
        lines.append("[No instructions decoded - offset may be wrong. Use r2_command for precise control.]")

    return "\n".join(lines)


def unpack_upx(binary_path: str, **kwargs) -> str:
    """Attempt UPX unpacking."""
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    if not shutil.which("upx"):
        return "[ERROR] upx not found on PATH. Install with: brew install upx (macOS) or apt install upx (Linux)"

    from rozetta.tools.executor import run_command_safe
    from rozetta.utils.files import artifact
    unpacked = artifact(path.stem + "_unpacked" + path.suffix)
    result = run_command_safe(["upx", "-d", binary_path], export=unpacked)
    if unpacked.exists():
        return f"UPX unpacking successful!\nUnpacked binary saved to: {unpacked}\n\n{result}"
    else:
        return f"UPX unpacking result:\n{result}\n\nNote: If this failed, the binary may not be UPX-packed or may use a modified UPX stub."
