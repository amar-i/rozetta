"""Cross-reference analysis."""

from __future__ import annotations

import shutil
from pathlib import Path


def _r2_xref(binary_path: str, target: str, direction: str) -> str:
    """direction: 'to' or 'from'"""
    if not shutil.which("r2"):
        return "[ERROR] radare2 not available"

    from rozetta.tools.executor import run_command_safe

    if target.startswith("0x"):
        seek = f"s {target}"
    else:
        # The name depends on the format. A failed seek keeps the last one that worked.
        seek = f"s {target};s sym._{target};s sym.{target}"

    cmd = "axt" if direction == "to" else "axff"
    r2_cmds = f"aaa;{seek};{cmd}"
    result = run_command_safe(["r2", "-q", "-c", r2_cmds, binary_path], timeout=60)
    return result or f"[No {direction} cross-references found for {target}]"


def xrefs_to(binary_path: str, target: str, **kwargs) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"
    return f"[Cross-references TO {target}]\n" + _r2_xref(binary_path, target, "to")


def xrefs_from(binary_path: str, target: str, **kwargs) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"
    return f"[Cross-references FROM {target}]\n" + _r2_xref(binary_path, target, "from")
