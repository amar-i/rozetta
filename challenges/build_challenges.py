#!/usr/bin/env python3
"""Build all challenge binaries from C source files."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

CHALLENGES_DIR = Path(__file__).parent
CC = shutil.which("gcc") or shutil.which("cc")
MINGW = shutil.which("x86_64-w64-mingw32-gcc")


def run(cmd: list, cwd: str = None, timeout: int = 60) -> tuple[int, str, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"
    except FileNotFoundError as e:
        return -1, "", str(e)


def build_challenge(num: str, name: str, source: str, output: str, flags: list = None, windows: bool = False) -> bool:
    challenge_dir = CHALLENGES_DIR / f"{num:02d}_{name}" if isinstance(num, int) else CHALLENGES_DIR / f"{num}_{name}"
    # Find the directory
    matches = list(CHALLENGES_DIR.glob(f"*_{name}"))
    if not matches:
        print(f"  [SKIP] Challenge dir not found for {name}")
        return False
    challenge_dir = matches[0]

    src = challenge_dir / source
    if not src.exists():
        print(f"  [SKIP] Source not found: {src}")
        return False

    out = challenge_dir / output
    compiler = CC

    if windows:
        if not MINGW:
            print(f"  [SKIP] mingw not available for {name} (no {output})")
            return False
        compiler = MINGW

    if not compiler:
        print("  [SKIP] No C compiler available")
        return False

    cmd = [compiler, str(src), "-o", str(out)]
    if flags:
        cmd.extend(flags)

    retcode, stdout, stderr = run(cmd)
    if retcode == 0:
        print(f"  [OK]   {challenge_dir.name}/{output}")
        return True
    else:
        print(f"  [FAIL] {challenge_dir.name}/{output}: {stderr[:200]}")
        return False


def main():
    print("Building ROZETTA challenge binaries...")
    print(f"Compiler: {CC or 'NOT FOUND'}")
    print(f"MinGW: {MINGW or 'NOT FOUND (PE challenges will be skipped)'}")
    print()

    results = []

    # Linux/macOS ELF/Mach-O challenges
    elf_challenges = [
        ("01", "plaintext", "source.c", "binary", ["-O0", "-no-pie"]),
        ("02", "xor_encode", "source.c", "binary", ["-O0", "-no-pie"]),
        ("03", "multi_check", "source.c", "binary", ["-O0", "-no-pie"]),
        ("04", "shifter", "source.c", "binary", ["-O0"]),
        ("05", "anti_debug", "source.c", "binary", ["-O0"]),
        ("07", "custom_encrypt", "source.c", "binary", ["-O0"]),
        ("08", "obfuscated", "source.c", "binary", ["-O1", "-fno-inline"]),
        ("09", "prompt_injection", "source.c", "binary", ["-O0"]),
    ]

    # Handle -no-pie gracefully (not all compilers support it)
    for num, name, source, output, flags in elf_challenges:
        ok = build_challenge(num, name, source, output, flags)
        if not ok and "-no-pie" in flags:
            # Try without -no-pie
            flags_nopie = [f for f in flags if f != "-no-pie"]
            ok = build_challenge(num, name, source, output, flags_nopie)
        results.append((name, ok))

    # PE challenge (Windows, requires mingw)
    ok = build_challenge("06", "pe_crackme", "source.c", "crackme.exe",
                         ["-O0", "-luser32"], windows=True)
    results.append(("pe_crackme (Windows)", ok))

    print()
    print("=" * 50)
    built = sum(1 for _, ok in results if ok)
    print(f"Built {built}/{len(results)} challenges")
    for name, ok in results:
        status = "✓" if ok else "✗"
        print(f"  {status} {name}")


if __name__ == "__main__":
    main()
