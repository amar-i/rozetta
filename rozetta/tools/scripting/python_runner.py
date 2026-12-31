"""Write and execute Python scripts for custom analysis."""

from __future__ import annotations

import sys
from pathlib import Path

SCRIPT_PREAMBLE = """
import os
import sys
import struct
import base64
import hashlib
import itertools
import binascii
import re
import json
import math
from pathlib import Path

BINARY_PATH = os.environ.get("BINARY_PATH", "")
CHALLENGE_TEXT = os.environ.get("CHALLENGE_TEXT", "")

# Helper: read binary
def read_binary():
    if not BINARY_PATH:
        raise RuntimeError("No BINARY_PATH is available in this text-only solve.")
    return Path(BINARY_PATH).read_bytes()

# Helper: xor decode
def xor_decode(data, key):
    if isinstance(key, int):
        return bytes(b ^ key for b in data)
    key = bytes(key) if not isinstance(key, bytes) else key
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

# Helper: is printable
def is_printable(data):
    return all(0x20 <= b <= 0x7e or b in (9, 10, 13) for b in data)

# Optional imports
try:
    import pefile
except Exception:
    pefile = None

try:
    import lief
except Exception:
    lief = None

try:
    import capstone
except Exception:
    capstone = None

try:
    import contextlib, io
    with contextlib.redirect_stdout(io.StringIO()):  # z3 prints when its library is missing
        import z3
except Exception:
    z3 = None
    if "z3" in Path(__file__).read_text().split("# User code")[-1]:
        print("Z3 unavailable. Install rozetta[solve].")

"""


def run(binary_path: str, code: str, description: str = "", **kwargs) -> str:
    """Write code to a temp file and execute it with the binary path in env."""
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] Binary not found: {binary_path}"

    return _script(code, description, target=binary_path)


def run_scratch(code: str, description="", challenge_text="", timeout=180):
    return _script(code, description, challenge=challenge_text, timeout=timeout)


def _script(code, description, **options):
    from rozetta.utils.sandbox import execute
    try:
        output = execute([sys.executable, "-I", "script.py"],
                         script=SCRIPT_PREAMBLE + SOLVE_HELPERS + "\n# User code\n" + code, **options)
        return (f"[Script: {description}]\n" if description else "") + (output or "(no output)")
    except OSError as exc:
        return f"[ERROR] Script execution failed: {exc}"


SOLVE_HELPERS = """
import socket as _socket
import time as _time
import tempfile as _tempfile

# Common CTF solving helpers available in write_and_run_script:

# XOR brute force
def brute_xor_single(data, check_fn=None):
    for key in range(256):
        decoded = bytes(b ^ key for b in data)
        if check_fn is None:
            try:
                s = decoded.decode("ascii")
                if all(0x20 <= ord(c) <= 0x7e for c in s):
                    print(f"Key 0x{key:02x}: {s[:80]}")
            except Exception:
                pass
        elif check_fn(decoded):
            print(f"Key 0x{key:02x}: {decoded}")

# ROT-n
def rot_n(s, n):
    result = []
    for c in s:
        if 'a' <= c <= 'z':
            result.append(chr((ord(c) - ord('a') + n) % 26 + ord('a')))
        elif 'A' <= c <= 'Z':
            result.append(chr((ord(c) - ord('A') + n) % 26 + ord('A')))
        else:
            result.append(c)
    return ''.join(result)

# Try all ROT values
def brute_rot(s):
    for n in range(1, 26):
        print(f"ROT-{n:2d}: {rot_n(s, n)}")

# ── Network helpers for speed/gauntlet challenges ────────────────────────────

class NetConn:
    \"\"\"Persistent TCP connection helper for multi-round speed challenges.\"\"\"
    def __init__(self, host, port, timeout=15):
        self.s = _socket.create_connection((host, port), timeout=timeout)
        self.s.settimeout(timeout)
        self.buf = b""

    def recv_until(self, marker, timeout=10):
        \"\"\"Read until marker bytes appear. Returns full buffered output up to and including marker.\"\"\"
        if isinstance(marker, str):
            marker = marker.encode()
        deadline = _time.monotonic() + timeout
        while marker not in self.buf:
            if _time.monotonic() > deadline:
                break
            try:
                chunk = self.s.recv(4096)
                if not chunk:
                    break
                self.buf += chunk
            except _socket.timeout:
                break
        idx = self.buf.find(marker)
        if idx == -1:
            out, self.buf = self.buf, b""
        else:
            out, self.buf = self.buf[:idx + len(marker)], self.buf[idx + len(marker):]
        return out.decode("utf-8", errors="replace")

    def recv_n(self, n, timeout=10):
        \"\"\"Read exactly n bytes.\"\"\"
        deadline = _time.monotonic() + timeout
        while len(self.buf) < n:
            if _time.monotonic() > deadline:
                break
            try:
                self.buf += self.s.recv(4096)
            except _socket.timeout:
                break
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv_all_quiet(self, quiet=0.5, timeout=10):
        \"\"\"Read until the socket goes quiet for `quiet` seconds.\"\"\"
        deadline = _time.monotonic() + timeout
        last = _time.monotonic()
        while _time.monotonic() < deadline:
            try:
                chunk = self.s.recv(4096)
                if not chunk:
                    break
                self.buf += chunk
                last = _time.monotonic()
            except _socket.timeout:
                if _time.monotonic() - last >= quiet:
                    break
        out, self.buf = self.buf, b""
        return out

    def send(self, data):
        if isinstance(data, str):
            data = (data + "\\n").encode()
        self.s.sendall(data)

    def close(self):
        self.s.close()

def save_binary(data: bytes) -> str:
    \"\"\"Save raw bytes to a temp file, return the path.\"\"\"
    f = _tempfile.NamedTemporaryFile(delete=False, suffix=".bin", prefix="rozetta_dl_")
    f.write(data)
    f.close()
    return f.name

def extract_strings(data: bytes, min_len=4) -> list:
    \"\"\"Extract printable ASCII strings from raw bytes.\"\"\"
    result, cur = [], []
    for b in data:
        if 0x20 <= b <= 0x7e:
            cur.append(chr(b))
        else:
            if len(cur) >= min_len:
                result.append(''.join(cur))
            cur = []
    if len(cur) >= min_len:
        result.append(''.join(cur))
    return result
"""
