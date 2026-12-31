"""Sandboxed binary execution."""

from __future__ import annotations

import platform
import shutil
from pathlib import Path


def run(binary_path: str, args: list = None, stdin: str = None, timeout: int = 10, **kwargs) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    data = path.read_bytes()[:4]

    # Platform compatibility check
    if platform.system() == "Darwin" and data == b"\x7fELF":
        return (
            "[ERROR] Cannot run ELF binary on macOS directly.\n"
            "Options:\n"
            "  1. Use Docker: docker run --rm -v $(pwd):/work rozetta rozetta solve /work/<binary> --goal '...'\n"
            "  2. Use 'emulate_function' for emulation-based analysis (cross-platform)\n"
            "  3. Use 'ltrace_trace' inside Docker"
        )

    if data[:2] == b"MZ" and platform.system() != "Windows":
        if shutil.which("wine"):
            return _run_with_wine(binary_path, args or [], stdin, timeout)
        return (
            "[ERROR] PE binary requires Windows or Wine.\n"
            "Options:\n"
            "  1. Install Wine: brew install wine-stable (macOS)\n"
            "  2. Run in Docker with Wine support\n"
            "  3. Analyze statically with pe_analyze, disassemble, write_and_run_script"
        )

    from rozetta.tools.executor import run_command_safe
    return run_command_safe([binary_path, *(args or [])], timeout=timeout,
                            target=binary_path, run=True, input_data=stdin)


def _run_with_wine(binary_path: str, args: list, stdin: str, timeout: int) -> str:
    from rozetta.tools.executor import run_command_safe
    cmd = ["wine", binary_path] + args
    result = run_command_safe(cmd, target=binary_path, run=True, timeout=timeout, input_data=stdin)
    return f"[Wine execution]\n{result}"
