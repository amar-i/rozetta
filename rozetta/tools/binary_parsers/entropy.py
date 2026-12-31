"""Per-section and overall entropy analysis."""

from __future__ import annotations

import math
from pathlib import Path


def run(binary_path: str, **kwargs) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    data = path.read_bytes()
    overall = _compute_overall_entropy(data)

    lines = [
        "=== Entropy Analysis ===",
        f"File size: {len(data):,} bytes",
        f"Overall entropy: {overall:.4f} / 8.0",
    ]

    if overall > 7.2:
        lines.append("  ► VERY HIGH - strong indication of packing, encryption, or compression")
    elif overall > 6.5:
        lines.append("  ► HIGH - possible packing or encrypted data sections")
    elif overall > 5.5:
        lines.append("  ► MODERATE - typical for compiled executables with some compressed data")
    else:
        lines.append("  ► NORMAL - typical unobfuscated binary")

    # Per-section analysis via lief
    lines.append("\n=== Section Entropy ===")
    try:
        import lief
        binary = lief.parse(binary_path)
        if binary:
            for section in binary.sections:
                content = bytes(section.content) if section.content is not None else b""
                if not content:
                    continue
                ent = _compute_overall_entropy(content)
                name = section.name.strip("\x00")
                hint = ""
                if ent > 7.0:
                    hint = "  ← PACKED/ENCRYPTED"
                elif ent > 6.5:
                    hint = "  ← elevated"
                elif ent < 1.0:
                    hint = "  ← mostly zeros"
                lines.append(f"  {name:<20} {len(content):>8,} bytes   entropy={ent:.4f}{hint}")
        else:
            lines.append("  [lief could not parse sections - showing chunk analysis]")
            _chunk_entropy(data, lines)
    except ImportError:
        lines.append("  [lief not available - showing chunk analysis]")
        _chunk_entropy(data, lines)

    # Byte frequency histogram
    lines.append("\n=== Byte Frequency (top 16 most common) ===")
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    sorted_freq = sorted(enumerate(freq), key=lambda x: x[1], reverse=True)[:16]
    for byte_val, count in sorted_freq:
        pct = count / len(data) * 100
        bar = "█" * int(pct * 2)
        char = chr(byte_val) if 0x20 <= byte_val <= 0x7e else "."
        lines.append(f"  0x{byte_val:02x} {char!r:3} {count:>8,} ({pct:5.2f}%) {bar}")

    return "\n".join(lines)


def _compute_overall_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c > 0:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def _chunk_entropy(data: bytes, lines: list, chunk_size: int = 4096) -> None:
    for i in range(0, len(data), chunk_size):
        chunk = data[i:i + chunk_size]
        ent = _compute_overall_entropy(chunk)
        hint = " ← HIGH" if ent > 7.0 else ""
        lines.append(f"  Offset 0x{i:08x}-0x{i+len(chunk):08x}  entropy={ent:.4f}{hint}")
