"""ELF analysis via lief."""

from __future__ import annotations

from pathlib import Path


def run(binary_path: str, **kwargs) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    data = path.read_bytes()
    if data[:4] != b"\x7fELF":
        return "[ERROR] Not an ELF file"

    lines = ["=== ELF Analysis (lief) ==="]

    try:
        import lief
        binary = lief.parse(binary_path)
        if not binary or not isinstance(binary, lief.ELF.Binary):
            return "[ERROR] lief could not parse as ELF"

        hdr = binary.header
        lines.append("\n[ELF HEADER]")
        lines.append(f"  Architecture: {hdr.machine_type}")
        lines.append(f"  Class: {hdr.identity_class}")
        lines.append(f"  Data: {hdr.identity_data}")
        lines.append(f"  Type: {hdr.file_type}")
        lines.append(f"  Entry point: 0x{hdr.entrypoint:x}")
        lines.append(f"  Number of sections: {hdr.numberof_sections}")
        lines.append(f"  Number of segments: {hdr.numberof_segments}")

        # Sections
        lines.append("\n[SECTIONS]")
        for s in binary.sections:
            lines.append(f"  {s.name:<20} type={s.type!s:<15} va=0x{s.virtual_address:08x} size={s.size:>8,}")

        # Segments
        lines.append("\n[SEGMENTS]")
        for seg in binary.segments:
            lines.append(f"  {seg.type!s:<20} va=0x{seg.virtual_address:08x} size={seg.virtual_size:>8,} flags={seg.flags!s}")

        # Symbols
        symbols = list(binary.symbols)
        if symbols:
            lines.append(f"\n[SYMBOLS] ({len(symbols)} total, showing first 50)")
            for sym in symbols[:50]:
                lines.append(f"  0x{sym.value:08x}  {sym.type!s:<12} {sym.name}")

        # Dynamic entries
        dynamic = list(binary.dynamic_entries)
        if dynamic:
            lines.append("\n[DYNAMIC ENTRIES]")
            for entry in dynamic:
                try:
                    lines.append(f"  {entry.tag!s:<20} = {entry.value if hasattr(entry, 'value') else '?'}")
                except Exception:
                    pass

        # Imported functions
        imp = list(binary.imported_functions)
        if imp:
            lines.append("\n[IMPORTED FUNCTIONS]")
            for f in imp:
                lines.append(f"  {f}")

        # Exported functions
        exp = list(binary.exported_functions)
        if exp:
            lines.append("\n[EXPORTED FUNCTIONS]")
            for f in exp:
                lines.append(f"  {f}")

        # Libraries
        libs = list(binary.libraries)
        if libs:
            lines.append("\n[LIBRARIES]")
            for lib in libs:
                lines.append(f"  {lib}")

        # GNU notes
        notes = list(binary.notes)
        if notes:
            lines.append("\n[NOTES]")
            for note in notes:
                lines.append(f"  {note.name}: type={note.type}")

    except ImportError:
        lines.append("[ERROR] lief not installed. Install with: pip install lief")
    except Exception as e:
        lines.append(f"[lief error: {e}]")

    return "\n".join(lines)
