"""Parse PE/ELF/Mach-O headers."""

from __future__ import annotations

from pathlib import Path


def run(binary_path: str, **kwargs) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    data = path.read_bytes()

    if data[:2] == b"MZ":
        return _parse_pe_headers(binary_path)
    elif data[:4] == b"\x7fELF":
        return _parse_elf_headers(binary_path)
    elif data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
                      b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return _parse_macho_headers(binary_path)
    else:
        return f"Unknown format - magic bytes: {data[:8].hex()}"


def _parse_pe_headers(binary_path: str) -> str:
    lines = ["=== PE Headers ==="]
    try:
        import pefile
        pe = pefile.PE(binary_path)
        lines.append(f"Machine: 0x{pe.FILE_HEADER.Machine:04x} ({pe.OPTIONAL_HEADER.Magic:#06x})")
        lines.append(f"TimeDateStamp: {pe.FILE_HEADER.TimeDateStamp}")
        lines.append(f"NumberOfSections: {pe.FILE_HEADER.NumberOfSections}")
        lines.append(f"ImageBase: 0x{pe.OPTIONAL_HEADER.ImageBase:08x}")
        lines.append(f"AddressOfEntryPoint: 0x{pe.OPTIONAL_HEADER.AddressOfEntryPoint:08x}")
        lines.append(f"SizeOfImage: {pe.OPTIONAL_HEADER.SizeOfImage:,}")
        lines.append(f"Subsystem: {pe.OPTIONAL_HEADER.Subsystem} (1=native,2=GUI,3=CUI)")
        lines.append(f"DllCharacteristics: 0x{pe.OPTIONAL_HEADER.DllCharacteristics:04x}")
        if hasattr(pe, "RICH_HEADER") and pe.RICH_HEADER:
            lines.append("RichHeader: present (compiler fingerprint)")
        pe.close()
    except ImportError:
        lines.append("[pefile not installed - using lief]")
        return _parse_via_lief(binary_path, "PE")
    except Exception as e:
        lines.append(f"[pefile error: {e}]")
    return "\n".join(lines)


def _parse_elf_headers(binary_path: str) -> str:
    return _parse_via_lief(binary_path, "ELF")


def _parse_macho_headers(binary_path: str) -> str:
    return _parse_via_lief(binary_path, "MACHO")


def _parse_via_lief(binary_path: str, fmt: str) -> str:
    lines = [f"=== {fmt} Headers (lief) ==="]
    try:
        import lief
        binary = lief.parse(binary_path)
        if not binary:
            return f"[ERROR] lief could not parse {binary_path}"

        lines.append(f"Format: {binary.format.name}")

        if hasattr(binary, "header"):
            hdr = binary.header
            for attr in dir(hdr):
                if not attr.startswith("_"):
                    try:
                        val = getattr(hdr, attr)
                        if not callable(val):
                            lines.append(f"  {attr}: {val}")
                    except Exception:
                        pass
    except ImportError:
        lines.append("[lief not installed]")
    except Exception as e:
        lines.append(f"[lief error: {e}]")
    return "\n".join(lines)
