"""Deep PE analysis via pefile + lief."""

from __future__ import annotations

import math
from datetime import UTC
from pathlib import Path


def run(
    binary_path: str, include_resources: bool = True, include_overlay: bool = True, **kwargs
) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    data = path.read_bytes()
    if data[:2] != b"MZ":
        return "[ERROR] Not a PE file (missing MZ magic)"

    lines = ["=== PE Analysis ==="]

    try:
        import pefile

        pe = pefile.PE(binary_path, fast_load=False)
        pe.parse_data_directories()

        # Basic header info
        lines.append("\n[FILE HEADER]")
        lines.append(f"  Machine: 0x{pe.FILE_HEADER.Machine:04x}")
        lines.append(f"  NumberOfSections: {pe.FILE_HEADER.NumberOfSections}")
        lines.append(
            f"  TimeDateStamp: {pe.FILE_HEADER.TimeDateStamp} ({_ts_to_str(pe.FILE_HEADER.TimeDateStamp)})"
        )
        lines.append(f"  Characteristics: 0x{pe.FILE_HEADER.Characteristics:04x}")

        lines.append("\n[OPTIONAL HEADER]")
        lines.append(
            f"  Magic: 0x{pe.OPTIONAL_HEADER.Magic:04x} ({'PE32+' if pe.OPTIONAL_HEADER.Magic == 0x20B else 'PE32'})"
        )
        lines.append(f"  ImageBase: 0x{pe.OPTIONAL_HEADER.ImageBase:016x}")
        lines.append(f"  AddressOfEntryPoint: 0x{pe.OPTIONAL_HEADER.AddressOfEntryPoint:08x}")
        lines.append(f"  SizeOfImage: {pe.OPTIONAL_HEADER.SizeOfImage:,}")
        lines.append(f"  SizeOfHeaders: {pe.OPTIONAL_HEADER.SizeOfHeaders}")
        lines.append(
            f"  Subsystem: {pe.OPTIONAL_HEADER.Subsystem} ({_subsystem_name(pe.OPTIONAL_HEADER.Subsystem)})"
        )
        lines.append(
            f"  DllCharacteristics: 0x{pe.OPTIONAL_HEADER.DllCharacteristics:04x} ({_dll_chars(pe.OPTIONAL_HEADER.DllCharacteristics)})"
        )
        lines.append(f"  CheckSum: 0x{pe.OPTIONAL_HEADER.CheckSum:08x}")

        # Sections
        lines.append("\n[SECTIONS]")
        for s in pe.sections:
            name = s.Name.decode("utf-8", errors="replace").rstrip("\x00")
            ent = _entropy(s.get_data())
            lines.append(
                f"  {name:<12} VirtAddr=0x{s.VirtualAddress:08x} VirtSize={s.Misc_VirtualSize:>8,} RawSize={s.SizeOfRawData:>8,} Entropy={ent:.3f}"
            )

        # Imports
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            lines.append("\n[IMPORTS]")
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode("utf-8", errors="replace")
                funcs = []
                for imp in entry.imports:
                    if imp.name:
                        funcs.append(imp.name.decode("utf-8", errors="replace"))
                    else:
                        funcs.append(f"ord({imp.ordinal})")
                lines.append(f"  {dll}:")
                for f in funcs[:20]:
                    lines.append(f"    - {f}")
                if len(funcs) > 20:
                    lines.append(f"    ... [{len(funcs) - 20} more]")

        # Exports
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            lines.append("\n[EXPORTS]")
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols[:50]:
                if exp.name:
                    lines.append(
                        f"  0x{exp.address:08x}  {exp.name.decode('utf-8', errors='replace')}"
                    )

        # Resources
        if include_resources and hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
            lines.append("\n[RESOURCES]")
            try:
                _dump_resources(pe, lines)
            except Exception as e:
                lines.append(f"  [resource parse error: {e}]")

        # TLS callbacks
        if hasattr(pe, "DIRECTORY_ENTRY_TLS"):
            lines.append("\n[TLS CALLBACKS]")
            tls = pe.DIRECTORY_ENTRY_TLS.struct
            if hasattr(tls, "AddressOfCallBacks") and tls.AddressOfCallBacks:
                lines.append(f"  TLS callback array at 0x{tls.AddressOfCallBacks:08x}")
                lines.append("  ► TLS callbacks execute BEFORE main() - check them!")

        # Debug info
        if hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
            lines.append("\n[DEBUG]")
            for dbg in pe.DIRECTORY_ENTRY_DEBUG:
                if hasattr(dbg, "entry") and hasattr(dbg.entry, "PdbFileName"):
                    pdb = dbg.entry.PdbFileName.decode("utf-8", errors="replace").rstrip("\x00")
                    lines.append(f"  PDB: {pdb}")

        # Rich header (compiler fingerprint)
        if hasattr(pe, "RICH_HEADER") and pe.RICH_HEADER:
            lines.append("\n[RICH HEADER] (compiler fingerprint)")
            lines.append(f"  XOR key: 0x{pe.RICH_HEADER.key:08x}")
            for entry in pe.RICH_HEADER.entries[:10]:
                lines.append(f"  {entry}")

        # Overlay
        if include_overlay:
            overlay = pe.get_overlay()
            if overlay:
                lines.append("\n[OVERLAY DATA]")
                lines.append(f"  Size: {len(overlay):,} bytes at end of file")
                lines.append(f"  First 32 bytes: {overlay[:32].hex()}")
                ent = _entropy(overlay)
                lines.append(f"  Entropy: {ent:.3f}")

        pe.close()
    except ImportError:
        lines.append("[pefile not installed - using lief fallback]")
        lines.extend(_lief_pe_analysis(binary_path))

    return "\n".join(lines)


def _dump_resources(pe, lines: list) -> None:
    """Recursively dump resource directory."""
    import pefile

    for resource_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        if hasattr(resource_type, "name") and resource_type.name:
            type_name = str(resource_type.name)
        else:
            type_name = pefile.RESOURCE_TYPE.get(
                resource_type.struct.Id, f"Type_{resource_type.struct.Id}"
            )
        if hasattr(resource_type, "directory"):
            for res in resource_type.directory.entries[:5]:
                if hasattr(res, "directory"):
                    for lang in res.directory.entries[:3]:
                        data = pe.get_data(lang.data.struct.OffsetToData, lang.data.struct.Size)
                        ent = _entropy(data)
                        lines.append(
                            f"  {type_name} [{lang.data.struct.OffsetToData:#x}] size={lang.data.struct.Size:,} entropy={ent:.3f}"
                        )


def _lief_pe_analysis(binary_path: str) -> list[str]:
    lines = []
    try:
        import lief

        pe = lief.parse(binary_path)
        if pe:
            lines.append(f"Entry point: 0x{pe.optional_header.addressof_entrypoint:x}")
            lines.append(f"Sections: {len(pe.sections)}")
            for s in pe.sections:
                lines.append(f"  {s.name:<12} va=0x{s.virtual_address:08x}")
    except Exception as e:
        lines.append(f"[lief error: {e}]")
    return lines


def _ts_to_str(ts: int) -> str:
    try:
        from datetime import datetime

        return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%d")
    except Exception:
        return "?"


def _subsystem_name(n: int) -> str:
    return {
        1: "Native",
        2: "Windows GUI",
        3: "Windows CUI",
        7: "POSIX CUI",
        9: "Windows CE",
        10: "EFI",
    }.get(n, f"Unknown({n})")


def _dll_chars(n: int) -> str:
    flags = []
    if n & 0x0040:
        flags.append("DYNAMIC_BASE")
    if n & 0x0100:
        flags.append("NX_COMPAT")
    if n & 0x0400:
        flags.append("NO_SEH")
    if n & 0x4000:
        flags.append("GUARD_CF")
    if n & 0x8000:
        flags.append("TERMINAL_SERVER_AWARE")
    return "|".join(flags) or "none"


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
