"""Mach-O analysis via lief."""

from __future__ import annotations

from pathlib import Path


def run(binary_path: str, **kwargs) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    data = path.read_bytes()
    macho_magics = (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
                    b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")
    if data[:4] not in macho_magics:
        return "[ERROR] Not a Mach-O file"

    lines = ["=== Mach-O Analysis (lief) ==="]

    try:
        import lief
        binary = lief.parse(binary_path)
        if not binary or not isinstance(binary, lief.MachO.Binary):
            # Try fat binary
            fat = lief.MachO.parse(binary_path)
            if fat:
                lines.append(f"Fat binary with {fat.size} architectures")
                binary = fat.at(0)
            else:
                return "[ERROR] lief could not parse Mach-O"

        hdr = binary.header
        lines.append("\n[MACH-O HEADER]")
        lines.append(f"  CPU type: {hdr.cpu_type}")
        lines.append(f"  CPU subtype: {hdr.cpu_subtype}")
        lines.append(f"  File type: {hdr.file_type}")
        lines.append(f"  Number of commands: {hdr.nb_cmds}")

        # Load commands
        lines.append("\n[LOAD COMMANDS]")
        for cmd in binary.commands:
            lines.append(f"  {cmd.command!s:<30} offset=0x{cmd.command_offset:x} size={cmd.size}")

        # Sections
        lines.append("\n[SECTIONS]")
        for s in binary.sections:
            lines.append(f"  {s.segment_name}.{s.name:<20} va=0x{s.virtual_address:08x} size={s.size:>8,}")

        # Segments
        lines.append("\n[SEGMENTS]")
        for seg in binary.segments:
            lines.append(f"  {seg.name:<20} va=0x{seg.virtual_address:08x} size={seg.virtual_size:>8,}")

        # Symbols
        symbols = list(binary.symbols)
        if symbols:
            lines.append(f"\n[SYMBOLS] ({len(symbols)} total)")
            for sym in symbols[:50]:
                lines.append(f"  0x{sym.value:08x}  {sym.name}")

        # Libraries
        libs = list(binary.libraries)
        if libs:
            lines.append("\n[LIBRARIES]")
            for lib in libs:
                lines.append(f"  {lib.name}")

        # Entry point
        try:
            ep = binary.entrypoint
            lines.append(f"\nEntry point: 0x{ep:x}")
        except Exception:
            pass

        # Code signature
        try:
            cs = binary.code_signature
            if cs:
                lines.append("\n[CODE SIGNATURE]")
                lines.append(f"  Present: yes, data_size={cs.data_size}")
        except Exception:
            pass

    except ImportError:
        lines.append("[ERROR] lief not installed. Install with: pip install lief")
    except Exception as e:
        lines.append(f"[lief error: {e}]")

    return "\n".join(lines)
