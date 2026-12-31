"""Decompilation to pseudo-C."""

from __future__ import annotations

import shutil
from pathlib import Path


def run(binary_path: str, target: str = "main", **kwargs) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    if not shutil.which("r2"):
        return "[ERROR] radare2 not available. Install with: brew install radare2"

    from rozetta.tools.executor import run_command_safe

    # Seek to function
    if target.startswith("0x"):
        seek = f"s {target}"
    else:
        seek = f"s sym.{target}"

    # Try r2ghidra first (best quality)
    r2_cmds = f"aaa;{seek};pdg"
    result = run_command_safe(["r2", "-q", "-c", r2_cmds, binary_path], timeout=60)

    if result and "[ERROR]" not in result and "Cannot find" not in result and len(result.strip()) > 10:
        return f"[r2ghidra decompilation of {target}]\n{result}"

    # Try r2dec
    r2_cmds = f"aaa;{seek};pdd"
    result = run_command_safe(["r2", "-q", "-c", r2_cmds, binary_path], timeout=60)
    if result and "[ERROR]" not in result and len(result.strip()) > 10:
        return f"[r2dec decompilation of {target}]\n{result}"

    # Fall back to pdc (built-in pseudo-C)
    r2_cmds = f"aaa;{seek};pdc"
    result = run_command_safe(["r2", "-q", "-c", r2_cmds, binary_path], timeout=60)
    if result and "[ERROR]" not in result and len(result.strip()) > 10:
        return f"[pdc pseudo-C of {target}]\n{result}"

    # Final fallback: just disassemble
    r2_cmds = f"aaa;{seek};pdf"
    result = run_command_safe(["r2", "-q", "-c", r2_cmds, binary_path], timeout=60)
    return f"[Decompiler unavailable, showing disassembly of {target}]\n{result}"
