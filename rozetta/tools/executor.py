"""Safe subprocess execution with timeouts and error handling."""

from __future__ import annotations

import shlex
import shutil


class ToolError(Exception):
    pass


def run_command(cmd, timeout=30, input_data=None, *, target=None, run=False, export=None):
    from rozetta.utils.sandbox import execute

    if isinstance(cmd, str):
        cmd = shlex.split(cmd)
    try:
        return execute(cmd, target=target or cmd[-1], run=run, timeout=timeout,
                       stdin=input_data, export=export)
    except OSError as exc:
        raise ToolError(str(exc)) from None


def run_command_safe(
    cmd: list[str] | str,
    timeout: int = 30,
    **kwargs,
) -> str:
    """Like run_command but returns error string instead of raising."""
    try:
        return run_command(cmd, timeout=timeout, **kwargs)
    except ToolError as e:
        return f"[ERROR] {e}"
    except Exception as e:
        return f"[ERROR] Unexpected error: {e}"


def tool_requires(*binaries: str) -> str | None:
    """Check that all required binaries exist. Returns error string if any missing, else None."""
    missing = [b for b in binaries if not shutil.which(b)]
    if missing:
        return f"Required tools not available: {', '.join(missing)}"
    return None
