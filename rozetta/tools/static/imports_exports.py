"""Imports and exports analysis."""

from __future__ import annotations

import shutil
from pathlib import Path


def list_imports(binary_path: str, **kwargs) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    data = path.read_bytes()

    # PE via pefile (most reliable for PE)
    if data[:2] == b"MZ":
        result = _pe_imports(binary_path)
        if result:
            return result

    # rabin2 fallback
    if shutil.which("rabin2"):
        from rozetta.tools.executor import run_command_safe
        out = run_command_safe(["rabin2", "-i", binary_path], timeout=20)
        if out and "[ERROR]" not in out:
            return f"[rabin2 imports]\n{out}"

    # lief fallback
    return _lief_imports(binary_path)


def list_exports(binary_path: str, **kwargs) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    if shutil.which("rabin2"):
        from rozetta.tools.executor import run_command_safe
        out = run_command_safe(["rabin2", "-E", binary_path], timeout=20)
        if out and "[ERROR]" not in out:
            return f"[rabin2 exports]\n{out}"

    return _lief_exports(binary_path)


def _pe_imports(binary_path: str) -> str:
    try:
        import pefile
        pe = pefile.PE(binary_path)
        lines = ["=== PE Imports ==="]
        if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            lines.append("No import directory found.")
            pe.close()
            return "\n".join(lines)

        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("utf-8", errors="replace")
            lines.append(f"\n  {dll}:")
            for imp in entry.imports:
                if imp.name:
                    name = imp.name.decode("utf-8", errors="replace")
                    lines.append(f"    0x{imp.address:08x}  {name}")
                else:
                    lines.append(f"    0x{imp.address:08x}  ordinal={imp.ordinal}")
        pe.close()
        return "\n".join(lines)
    except ImportError:
        return ""
    except Exception as e:
        return f"[pefile import error: {e}]"


def _lief_imports(binary_path: str) -> str:
    try:
        import lief
        binary = lief.parse(binary_path)
        if not binary:
            return "[ERROR] lief could not parse binary"
        lines = ["=== Imports (lief) ==="]
        for imp in binary.imported_functions:
            lines.append(f"  {imp}")
        if hasattr(binary, "libraries"):
            lines.append("\nLibraries:")
            for lib in binary.libraries:
                lines.append(f"  {lib}")
        return "\n".join(lines)
    except ImportError:
        return "[ERROR] pefile and lief not available"
    except Exception as e:
        return f"[lief error: {e}]"


def _lief_exports(binary_path: str) -> str:
    try:
        import lief
        binary = lief.parse(binary_path)
        if not binary:
            return "[ERROR] lief could not parse binary"
        lines = ["=== Exports (lief) ==="]
        for exp in binary.exported_functions:
            lines.append(f"  {exp}")
        return "\n".join(lines)
    except ImportError:
        return "[ERROR] lief not available"
    except Exception as e:
        return f"[lief error: {e}]"
