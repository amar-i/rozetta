"""Byte/string/pattern search and binwalk scanning."""

from __future__ import annotations

import shutil
from pathlib import Path

# Known crypto constants for detection
CRYPTO_CONSTANTS = {
    "MD5 initial hash A": (b"\x01\x23\x45\x67", "MD5"),
    "MD5 initial hash B": (b"\x89\xab\xcd\xef", "MD5"),
    "SHA-1 K0": (b"\x5a\x82\x79\x99", "SHA-1"),
    "SHA-256 K0": (b"\x98\x2f\x8a\x42", "SHA-256"),
    "AES S-box start": (b"\x63\x7c\x77\x7b\xf2\x6b\x6f\xc5", "AES"),
    "AES rcon": (b"\x01\x02\x04\x08\x10\x20\x40\x80\x1b\x36", "AES"),
    "DES S-box": (b"\x0e\x04\x0d\x01\x02\x0f\x0b\x08", "DES"),
    "CRC32 poly": (b"\x04\xc1\x1d\xb7", "CRC32"),
    "RC4 KSA": (b"\x00\x01\x02\x03", "RC4 (potential)"),
    "Blowfish": (b"\x24\x3f\x6a\x88\x85\xa3\x08\xd3", "Blowfish P-array"),
    "XTEA delta": (b"\x61\xc8\x86\x9e", "XTEA"),
    "TEA delta": (b"\x9e\x37\x79\xb9", "TEA"),
}


def run(binary_path: str, pattern: str, max_results: int = 20, **kwargs) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"
    if pattern.startswith("/"):
        text = pattern[1:]
        needle = (text[:-1] if len(text) > 1 and text.endswith("/") else text).encode()
    else:
        try:
            needle = bytes.fromhex(pattern)
        except ValueError:
            return f"[ERROR] Invalid hex pattern: {pattern}. Use /text/ to search for text."
    if not needle:
        return "[ERROR] Empty pattern"

    data = path.read_bytes()
    limit = max(1, min(int(max_results), 500))
    hits, pos = [], data.find(needle)
    while pos != -1:
        hits.append(pos)
        pos = data.find(needle, pos + 1)
    if not hits:
        return f"[Search: {pattern}] Pattern not found."

    lines = [f"[Search: {pattern}]", f"Found {len(hits)} matches (file offset: bytes  text):"]
    for hit in hits[:limit]:
        chunk = data[hit : hit + 16]
        text = "".join(chr(c) if 32 <= c < 127 else "." for c in chunk)
        lines.append(f"  0x{hit:08x}: {chunk.hex(' ')}  {text}")
    if len(hits) > limit:
        lines.append(f"  ... {len(hits) - limit} more")
    return "\n".join(lines)


def search_crypto(binary_path: str, **kwargs) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    data = path.read_bytes()
    found = []

    for label, (constant, algo) in CRYPTO_CONSTANTS.items():
        pos = data.find(constant)
        if pos == -1 and len(constant) == 4 and "RC4" not in algo:
            pos = data.find(constant[::-1])  # Same constant, other byte order
        if pos != -1:
            found.append(f"  0x{pos:08x}: {algo} ({label})")

    if found:
        return "[Crypto constants found]\n" + "\n".join(found)
    return "[Crypto constant scan] No known crypto constants found in binary."


def binwalk_scan(binary_path: str, entropy: bool = False, **kwargs) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    if not shutil.which("binwalk"):
        # Try pure Python signature scan
        return _python_binwalk(path)

    from rozetta.tools.executor import run_command_safe
    cmd = ["binwalk"]
    if entropy:
        cmd.append("-E")
    cmd.append(binary_path)
    out = run_command_safe(cmd, timeout=60)
    return f"[binwalk scan]\n{out}"


def _python_binwalk(path: Path) -> str:
    data = path.read_bytes()
    signatures = [
        (b"\x7fELF", "ELF binary"),
        (b"MZ", "PE/DOS executable"),
        (b"\x89PNG", "PNG image"),
        (b"\xff\xd8\xff", "JPEG image"),
        (b"PK\x03\x04", "ZIP archive"),
        (b"GIF8", "GIF image"),
        (b"BZh", "BZIP2 compressed"),
        (b"\x1f\x8b", "GZIP compressed"),
        (b"7z\xbc\xaf", "7-ZIP archive"),
        (b"ustar", "TAR archive"),
        (b"\xca\xfe\xba\xbe", "Java class / Fat Mach-O"),
        (b"dex\n", "Android DEX"),
        (b"ITSF", "CHM help file"),
        (b"\xd0\xcf\x11\xe0", "OLE2 (MS Office) compound file"),
    ]

    found = [f"[Python signature scan of {path.name}]"]
    for sig, label in signatures:
        pos = 0
        while True:
            idx = data.find(sig, pos)
            if idx == -1:
                break
            found.append(f"  0x{idx:08x}: {label} ({sig.hex()})")
            pos = idx + 1

    if len(found) == 1:
        found.append("  No known signatures found.")
    return "\n".join(found)
