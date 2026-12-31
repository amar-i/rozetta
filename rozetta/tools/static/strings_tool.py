"""String extraction from binaries."""

from __future__ import annotations

import shutil
from pathlib import Path


def run(binary_path: str, min_length: int = 6, encoding: str = "both", section: str = None, **kwargs) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    results = []

    # Try rabin2 first (best results, includes offsets and encoding info)
    if shutil.which("rabin2"):
        from rozetta.tools.executor import run_command_safe
        cmd = ["rabin2", "-zz", binary_path]
        out = run_command_safe(cmd, timeout=20)
        if out and "[ERROR]" not in out:
            results.append("[rabin2 strings (-zz = all sections)]")
            lines = [line for line in out.splitlines() if line.strip()]
            # Filter by min length
            filtered = []
            for line in lines:
                parts = line.split()
                if len(parts) >= 5:
                    try:
                        length = int(parts[1])
                        if length >= min_length:
                            filtered.append(line)
                    except (ValueError, IndexError):
                        filtered.append(line)
                else:
                    filtered.append(line)
            results.append(f"Found {len(filtered)} strings (min_length={min_length}):")
            results.extend(filtered[:300])  # cap output
            if len(filtered) > 300:
                results.append(f"... [{len(filtered) - 300} more strings omitted]")
            return "\n".join(results)

    # Fall back to system `strings` command
    if shutil.which("strings"):
        from rozetta.tools.executor import run_command_safe
        cmd = ["strings", f"-n{min_length}"]
        if encoding in ("unicode", "both"):
            cmd.append("-el")  # little-endian unicode
        cmd.append(binary_path)
        out = run_command_safe(cmd, timeout=20)
        if out and "[ERROR]" not in out:
            lines = [line for line in out.splitlines() if line.strip()]
            results.append(f"[strings] Found {len(lines)} strings (min_length={min_length}):")
            results.extend(lines[:300])
            if len(lines) > 300:
                results.append(f"... [{len(lines) - 300} more omitted]")
            return "\n".join(results)

    # Pure Python fallback
    return _python_strings(path, min_length, encoding)


def _python_strings(path: Path, min_length: int, encoding: str) -> str:
    """Extract strings in pure Python."""
    data = path.read_bytes()
    found = []

    # ASCII strings
    if encoding in ("ascii", "both"):
        current = []
        for i, b in enumerate(data):
            if 0x20 <= b <= 0x7e:
                current.append(chr(b))
            else:
                if len(current) >= min_length:
                    s = "".join(current)
                    found.append((i - len(current), "ascii", s))
                current = []
        if len(current) >= min_length:
            found.append((len(data) - len(current), "ascii", "".join(current)))

    # UTF-16 LE strings
    if encoding in ("unicode", "both"):
        i = 0
        current = []
        start = 0
        while i + 1 < len(data):
            b1, b2 = data[i], data[i + 1]
            if 0x20 <= b1 <= 0x7e and b2 == 0:
                if not current:
                    start = i
                current.append(chr(b1))
                i += 2
            else:
                if len(current) >= min_length:
                    found.append((start, "utf-16le", "".join(current)))
                current = []
                i += 1

    found.sort(key=lambda x: x[0])
    lines = [f"[Python string extraction] Found {len(found)} strings:"]
    for offset, enc, s in found[:300]:
        lines.append(f"  0x{offset:08x}  [{enc}]  {s}")
    if len(found) > 300:
        lines.append(f"  ... [{len(found) - 300} more omitted]")
    return "\n".join(lines)
