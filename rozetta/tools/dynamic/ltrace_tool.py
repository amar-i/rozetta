"""Library call tracing via ltrace (Linux only)."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path


def run(binary_path: str, args: list = None, stdin: str = None, timeout: int = 15, **kwargs) -> str:
    if platform.system() == "Darwin":
        return "[ERROR] ltrace is not available on macOS. Use Docker (Linux) for this tool.\nAlternatives: use 'emulate_function' or 'write_and_run_script' for cross-platform analysis."

    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    if not shutil.which("ltrace"):
        return "[ERROR] ltrace not found. Install with: apt install ltrace"


    from rozetta.tools.executor import run_command_safe
    cmd = ["ltrace", "-f", "-e", "*", binary_path] + (args or [])
    result = run_command_safe(cmd, target=binary_path, run=True, timeout=timeout, input_data=stdin)
    return f"[ltrace output]\n{result}"
