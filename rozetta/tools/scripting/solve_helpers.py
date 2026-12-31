"""Reusable helpers for agent-written solving scripts."""

from __future__ import annotations

import base64
import binascii
from collections.abc import Callable, Iterable


def xor_decode(data: bytes, key: int | bytes | bytearray | str) -> bytes:
    """Decode bytes with a single-byte or repeating XOR key."""
    if isinstance(key, int):
        return bytes(byte ^ key for byte in data)
    if isinstance(key, str):
        key_bytes = key.encode()
    else:
        key_bytes = bytes(key)
    if not key_bytes:
        raise ValueError("XOR key must not be empty")
    return bytes(byte ^ key_bytes[index % len(key_bytes)] for index, byte in enumerate(data))


def is_printable(data: bytes, allow_newlines: bool = True) -> bool:
    allowed = {9, 10, 13} if allow_newlines else set()
    return all(0x20 <= byte <= 0x7E or byte in allowed for byte in data)


def brute_xor_single(
    data: bytes,
    check_fn: Callable[[bytes], bool] | None = None,
    min_printable_ratio: float = 0.85,
) -> list[tuple[int, bytes]]:
    """Return plausible single-byte XOR decodings."""
    matches: list[tuple[int, bytes]] = []
    for key in range(256):
        decoded = xor_decode(data, key)
        if check_fn and check_fn(decoded):
            matches.append((key, decoded))
            continue
        printable = sum(0x20 <= byte <= 0x7E or byte in (9, 10, 13) for byte in decoded)
        if decoded and printable / len(decoded) >= min_printable_ratio:
            matches.append((key, decoded))
    return matches


def rot_n(text: str, shift: int) -> str:
    result = []
    for char in text:
        if "a" <= char <= "z":
            result.append(chr((ord(char) - ord("a") + shift) % 26 + ord("a")))
        elif "A" <= char <= "Z":
            result.append(chr((ord(char) - ord("A") + shift) % 26 + ord("A")))
        else:
            result.append(char)
    return "".join(result)


def brute_rot(text: str) -> list[tuple[int, str]]:
    return [(shift, rot_n(text, shift)) for shift in range(1, 26)]


def try_base64(value: str | bytes) -> bytes | None:
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None


def chunks(data: bytes, size: int) -> Iterable[bytes]:
    if size <= 0:
        raise ValueError("chunk size must be positive")
    for offset in range(0, len(data), size):
        yield data[offset:offset + size]
