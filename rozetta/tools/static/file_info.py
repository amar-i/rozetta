"""Binary identification: file type, arch, format."""

from __future__ import annotations

import shutil
import struct
from pathlib import Path


def run(binary_path: str, **kwargs) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    lines = [f"File: {path.name}", f"Size: {path.stat().st_size:,} bytes"]

    # Try `file` command first
    if shutil.which("file"):
        from rozetta.tools.executor import run_command_safe
        result = run_command_safe(["file", binary_path])
        lines.append(f"file: {result.strip()}")

    # Parse magic bytes ourselves for reliability
    magic_info = _parse_magic(path)
    lines.extend(magic_info)

    # Try rabin2 for richer info
    if shutil.which("rabin2"):
        from rozetta.tools.executor import run_command_safe
        r = run_command_safe(["rabin2", "-I", binary_path], timeout=15)
        if r and "[ERROR]" not in r:
            lines.append("\n[rabin2 -I]\n" + r.strip())
    elif shutil.which("r2"):
        from rozetta.tools.executor import run_command_safe
        r = run_command_safe(["r2", "-q", "-c", "i", binary_path], timeout=15)
        if r and "[ERROR]" not in r:
            lines.append("\n[r2 info]\n" + r.strip())

    # Try lief as pure-Python fallback
    try:
        import lief
        binary = lief.parse(binary_path)
        if binary:
            lines.append(f"\n[lief] Format: {binary.format.name}")
            if hasattr(binary, "header"):
                hdr = binary.header
                if hasattr(hdr, "machine_type"):
                    lines.append(f"[lief] Machine: {hdr.machine_type}")
    except Exception:
        pass

    return "\n".join(lines)


def _parse_magic(path: Path) -> list[str]:
    lines = []
    try:
        data = path.read_bytes()
        if len(data) < 4:
            return ["[ERROR] File too small"]

        magic = data[:4]

        if data[:2] == b"MZ":
            lines.append("Format: PE (Windows Executable)")
            # Check PE offset
            pe_off = struct.unpack_from("<I", data, 0x3c)[0]
            if pe_off + 6 < len(data) and data[pe_off:pe_off+4] == b"PE\x00\x00":
                machine = struct.unpack_from("<H", data, pe_off + 4)[0]
                arch_map = {
                    0x014c: "x86 (32-bit)",
                    0x8664: "x86_64 (64-bit)",
                    0xAA64: "ARM64",
                    0x01c4: "ARM (Thumb-2)",
                    0x0200: "IA64",
                }
                lines.append(f"Architecture: {arch_map.get(machine, f'machine=0x{machine:04x}')}")
                chars_off = pe_off + 0x16
                if chars_off + 2 <= len(data):
                    chars = struct.unpack_from("<H", data, chars_off)[0]
                    is_dll = bool(chars & 0x2000)
                    lines.append(f"Type: {'DLL' if is_dll else 'EXE'}")

        elif magic[:4] == b"\x7fELF":
            lines.append("Format: ELF (Linux/Unix)")
            ei_class = data[4]
            ei_data = data[5]
            lines.append(f"Bitness: {'64-bit' if ei_class == 2 else '32-bit'}")
            lines.append(f"Endianness: {'little' if ei_data == 1 else 'big'}")
            e_type = struct.unpack_from("<H" if ei_data == 1 else ">H", data, 0x10)[0]
            type_map = {1: "relocatable", 2: "executable", 3: "shared library", 4: "core dump"}
            lines.append(f"Type: {type_map.get(e_type, f'type={e_type}')}")
            e_machine = struct.unpack_from("<H" if ei_data == 1 else ">H", data, 0x12)[0]
            mach_map = {
                0x03: "x86", 0x28: "ARM", 0x3e: "x86_64",
                0xb7: "ARM64", 0x08: "MIPS", 0x15: "PowerPC",
            }
            lines.append(f"Architecture: {mach_map.get(e_machine, f'machine=0x{e_machine:x}')}")

        elif magic[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
                           b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
            lines.append("Format: Mach-O (macOS/iOS)")
            is64 = magic in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")
            lines.append(f"Bitness: {'64-bit' if is64 else '32-bit'}")

        elif magic[:4] == b"dex\n":
            lines.append("Format: Android DEX (Dalvik Executable)")

        elif magic[:2] == b"PK":
            lines.append("Format: ZIP archive (may contain APK, JAR, docx, etc.)")

        elif data[:8] == b"\x89PNG\r\n\x1a\n":
            lines.append("Format: PNG image")

        elif data[:4] == b"%PDF":
            lines.append("Format: PDF document")

        elif data[:4] == b"CAFEBABE"[:4] or data[:4] == b"\xca\xfe\xba\xbe":
            lines.append("Format: Java class file or Universal Mach-O (fat binary)")

        else:
            lines.append(f"Format: Unknown (magic: {magic.hex()})")

    except Exception as e:
        lines.append(f"[magic parse error: {e}]")

    return lines
