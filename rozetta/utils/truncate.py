"""Smart output truncation and ANSI cleaning for context management."""

from __future__ import annotations

import re

_ANSI_RE = re.compile(r"\x1b(?:[@-Z\\-_]|\[[0-9;]*[ -/]*[@-~]|\][^\x07]*\x07)")


def strip_ansi(text: str) -> str:
    """Remove ANSI terminal escape codes (color, cursor, etc.) from text."""
    return _ANSI_RE.sub("", text)


def smart_truncate(text: str, max_chars: int = 6000, head_lines: int = 60, tail_lines: int = 40) -> str:
    """
    Truncate large tool output intelligently:
    - If within limit: return as-is
    - If over limit: keep first head_lines + last tail_lines, note truncation in middle
    """
    if len(text) <= max_chars:
        return text

    lines = text.splitlines()
    total_lines = len(lines)

    if total_lines <= head_lines + tail_lines:
        # Just truncate by chars
        return text[:max_chars] + f"\n... [truncated {len(text) - max_chars} chars]"

    head = "\n".join(lines[:head_lines])
    tail = "\n".join(lines[-tail_lines:])
    skipped = total_lines - head_lines - tail_lines

    result = f"{head}\n\n... [{skipped} lines omitted] ...\n\n{tail}"

    # Final safety check
    if len(result) > max_chars:
        result = result[:max_chars] + "\n... [further truncated]"

    return result


def truncate_middle(text: str, max_chars: int) -> str:
    """Simple middle truncation."""
    if len(text) <= max_chars:
        return text
    half = max_chars // 2
    return text[:half] + f"\n...[{len(text) - max_chars} chars omitted]...\n" + text[-half:]
