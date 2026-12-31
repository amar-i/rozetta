"""Section analysis."""

from __future__ import annotations

import math
from pathlib import Path


def run(binary_path: str, **kwargs) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    import shutil
    if shutil.which("rabin2"):
        from rozetta.tools.executor import run_command_safe
        out = run_command_safe(["rabin2", "-S", binary_path], timeout=20)
        if out and "[ERROR]" not in out:
            # Also add entropy per section
            entropy_info = _section_entropy(binary_path)
            return f"[rabin2 sections]\n{out}\n\n{entropy_info}"

    # Pure Python via lief
    return _lief_sections(binary_path)


def _section_entropy(binary_path: str) -> str:
    """Calculate entropy for each section."""
    lines = ["=== Section Entropy ==="]
    try:
        import lief
        binary = lief.parse(binary_path)
        if not binary:
            return ""

        for section in binary.sections:
            content = section.content
            if len(content) == 0:
                ent = 0.0
            else:
                ent = _entropy(bytes(content))
            packer_hint = ""
            if ent > 7.0:
                packer_hint = " ← HIGH (packed/encrypted?)"
            elif ent > 6.5:
                packer_hint = " ← elevated"
            lines.append(f"  {section.name:<20} entropy={ent:.3f}{packer_hint}")
    except Exception as e:
        lines.append(f"  [entropy error: {e}]")
    return "\n".join(lines)


def _entropy(data: bytes) -> float:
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


def _lief_sections(binary_path: str) -> str:
    lines = ["=== Sections (lief) ==="]
    try:
        import lief
        binary = lief.parse(binary_path)
        if not binary:
            return "[ERROR] lief could not parse"
        lines.append(f"{'Name':<20} {'VirtAddr':>12} {'VirtSize':>10} {'RawSize':>10} {'Entropy':>8}")
        lines.append("-" * 65)
        for s in binary.sections:
            content = bytes(s.content) if s.content is not None else b""
            ent = _entropy(content)
            lines.append(f"{s.name:<20} {s.virtual_address:>#12x} {getattr(s, 'virtual_size', s.size):>10} {s.size:>10} {ent:>8.3f}")
    except ImportError:
        lines.append("[lief not available]")
    except Exception as e:
        lines.append(f"[lief error: {e}]")
    return "\n".join(lines)
