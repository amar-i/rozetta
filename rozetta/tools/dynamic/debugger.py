"""radare2 debug-mode helpers."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path

from rozetta.tools.executor import run_command_safe


def run(
    binary_path: str,
    commands: list[str] | str | None = None,
    args: list[str] | None = None,
    timeout: int = 30,
    **kwargs,
) -> str:
    """Run a bounded radare2 debug session and return command output."""
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    if platform.system() == "Darwin":
        return (
            "[ERROR] The debugger needs Linux: macOS does not let sandboxed tools attach to a process. "
            "Use emulate_function or static analysis."
        )

    r2 = shutil.which("r2") or shutil.which("radare2")
    if not r2:
        return "[ERROR] radare2 is not installed; debugger mode unavailable."

    if commands is None:
        command_list = ["aaa", "db sym.main", "dc", "dr", "q"]
    elif isinstance(commands, str):
        command_list = [commands]
    else:
        command_list = list(commands)

    cmd = [r2, "-q", "-d"]
    for command in command_list:
        cmd.extend(["-c", command])
    cmd.append(binary_path)
    if args:
        cmd.extend(args)

    output = run_command_safe(cmd, target=binary_path, run=True, timeout=timeout)
    return f"[r2 debug]\n{output}"
