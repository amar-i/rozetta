"""Symbol listing and function discovery."""

from __future__ import annotations

import shutil
from pathlib import Path


def list_functions(binary_path: str, limit: int = 100, **kwargs) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    if shutil.which("r2"):
        from rozetta.tools.executor import run_command_safe
        # Run analysis then list functions
        out = run_command_safe(
            ["r2", "-q", "-c", "aaa;afl", binary_path],
            timeout=60,
        )
        if out and "[ERROR]" not in out:
            lines = [line for line in out.splitlines() if line.strip()]
            if len(lines) > limit:
                lines = lines[:limit] + [f"... [{len(lines) - limit} more functions]"]
            return f"[radare2 function list - {len(lines)} functions]\n" + "\n".join(lines)

    if shutil.which("nm"):
        from rozetta.tools.executor import run_command_safe
        out = run_command_safe(["nm", "-n", binary_path], timeout=15)
        if out and "[ERROR]" not in out:
            lines = out.splitlines()[:limit]
            return "[nm symbols]\n" + "\n".join(lines)

    if shutil.which("rabin2"):
        from rozetta.tools.executor import run_command_safe
        out = run_command_safe(["rabin2", "-s", binary_path], timeout=20)
        if out and "[ERROR]" not in out:
            return f"[rabin2 symbols]\n{out}"

    return _lief_symbols(binary_path, limit)


def _lief_symbols(binary_path: str, limit: int) -> str:
    try:
        import lief
        binary = lief.parse(binary_path)
        if not binary:
            return "[ERROR] Could not parse binary"
        lines = ["=== Symbols (lief) ==="]
        symbols = list(binary.symbols)[:limit]
        for sym in symbols:
            lines.append(f"  0x{sym.value:08x}  {sym.name}")
        if len(binary.symbols) > limit:
            lines.append(f"  ... [{len(binary.symbols) - limit} more]")
        return "\n".join(lines)
    except Exception as e:
        return f"[ERROR] {e}"
