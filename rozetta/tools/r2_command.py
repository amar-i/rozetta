"""Raw radare2 command passthrough."""

from __future__ import annotations

import shutil
from pathlib import Path


def run(binary_path: str, command: str, analyze_first: bool = False, **kwargs) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    if not shutil.which("r2"):
        return "[ERROR] radare2 not found. Install with: brew install radare2"

    from rozetta.tools.executor import run_command_safe

    if analyze_first:
        r2_cmds = f"aaa;{command}"
    else:
        r2_cmds = command

    result = run_command_safe(
        ["r2", "-q", "-c", r2_cmds, binary_path],
        timeout=60,
    )
    return result or "[No output from radare2]"
