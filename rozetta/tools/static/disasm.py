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
    """Disassemble without radare2. Shows code in a straight line from the start address."""
    try:
        import capstone
        import lief
    except ImportError:
        return "[ERROR] Neither radare2 nor capstone and lief are available"

    from rozetta.tools.dynamic.emulate import load

    arch, regions = load(Path(binary_path))
    modes = {
        "x86_64": (capstone.CS_ARCH_X86, capstone.CS_MODE_64),
        "x86": (capstone.CS_ARCH_X86, capstone.CS_MODE_32),
        "arm64": (capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM),
        "arm": (capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM),
    }
    if arch not in modes:
        return f"[ERROR] Unsupported processor: {arch}. Install radare2 for more."

    note, binary = "", lief.parse(binary_path)
    try:
        start = int(target, 16) if target.lower().startswith("0x") else None
    except ValueError:
        return f"[ERROR] Invalid address: {target}"
    if start is None and binary is not None:
        names = {target, "_" + target}
        start = next((s.value for s in binary.symbols if s.name in names and s.value), None)
        if start is None:
            start = binary.entrypoint
            if target not in {"entry", "entry0"}:
                note = f"No symbol named {target}. Showing the entry point instead.\n"
    elif start is None:
        start = regions[0][0]

    data = next((d[start - base :] for base, d in regions if base <= start < base + len(d)), b"")
    count = max(1, min(int(num_instructions), 2000))
    lines = [
        f"  0x{i.address:08x}:  {i.mnemonic:<10} {i.op_str}"
        for i in capstone.Cs(*modes[arch]).disasm(data[: count * 15], start, count)
    ]
    if not lines:
        return f"[ERROR] No instructions at 0x{start:x}. Try list_functions or list_sections."
    return f"{note}[capstone, {arch}, from 0x{start:x}]\n" + "\n".join(lines)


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
