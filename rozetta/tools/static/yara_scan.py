"""YARA rule scanning and packer detection."""

from __future__ import annotations

from pathlib import Path

# Built-in YARA rules
BUILTIN_RULES = {
    "packers": r"""
rule UPX_Packed {
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx2 = "UPX!" ascii
    condition:
        any of them
}

rule ASPack {
    strings:
        $a = ".aspack" ascii nocase
        $b = ".adata" ascii nocase
    condition:
        any of them
}

rule MPRESS {
    strings:
        $a = ".MPRESS1" ascii
        $b = ".MPRESS2" ascii
    condition:
        any of them
}

rule PECompact {
    strings:
        $a = "PECompact2" ascii
    condition:
        $a
}
""",
    "antidebug": r"""
rule IsDebuggerPresent {
    strings:
        $a = "IsDebuggerPresent" ascii
        $b = "CheckRemoteDebuggerPresent" ascii
    condition:
        any of them
}

rule Ptrace_AntiDebug {
    strings:
        $a = "ptrace" ascii
        $b = "PTRACE_TRACEME" ascii
    condition:
        any of them
}

rule AntiDebug_Misc {
    strings:
        $a = "NtQueryInformationProcess" ascii
        $b = "OutputDebugString" ascii
        $c = "DebugBreak" ascii
        $d = "GetTickCount" ascii
        $e = "ZwQueryInformationProcess" ascii
    condition:
        2 of them
}

rule TimingCheck {
    strings:
        $a = "QueryPerformanceCounter" ascii
        $b = "GetTickCount64" ascii
        $c = "timeGetTime" ascii
    condition:
        any of them
}
""",
    "crypto": r"""
rule Uses_Crypto_API {
    strings:
        $a = "CryptEncrypt" ascii
        $b = "CryptDecrypt" ascii
        $c = "CryptHashData" ascii
        $d = "CryptDeriveKey" ascii
        $e = "CryptGenRandom" ascii
    condition:
        any of them
}

rule AES_Sbox {
    strings:
        $sbox = { 63 7c 77 7b f2 6b 6f c5 30 01 67 2b fe d7 ab 76 }
    condition:
        $sbox
}

rule MD5_Constants {
    strings:
        $a = { 67 45 23 01 }
        $b = { ef cd ab 89 }
        $c = { 98 ba dc fe }
        $d = { 10 32 54 76 }
    condition:
        all of them
}

rule RC4_KSA {
    strings:
        $a = { 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f }
    condition:
        $a
}
""",
    "strings": r"""
rule Suspicious_Strings {
    strings:
        $flag1 = "FLAG{" ascii
        $flag2 = "CTF{" ascii
        $flag3 = "picoCTF{" ascii
        $flag4 = "HTB{" ascii
        $xor_hint = "XOR" ascii nocase
        $base64_chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" ascii
        $password = "password" ascii nocase
        $key = "secret_key" ascii nocase
    condition:
        any of them
}

rule Shell_Commands {
    strings:
        $a = "/bin/sh" ascii
        $b = "/bin/bash" ascii
        $c = "cmd.exe" ascii nocase
        $d = "powershell" ascii nocase
        $e = "system(" ascii
    condition:
        any of them
}
""",
}


def run(binary_path: str, rule_set: str = "all", **kwargs) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    try:
        import yara
    except ImportError:
        return _python_pattern_scan(binary_path)

    if rule_set == "all":
        rules_source = "\n".join(BUILTIN_RULES.values())
    else:
        rules_source = BUILTIN_RULES.get(rule_set, BUILTIN_RULES["packers"])

    try:
        rules = yara.compile(source=rules_source)
        matches = rules.match(binary_path)

        if not matches:
            return f"[YARA scan] No matches for rule_set='{rule_set}'"

        lines = [f"[YARA matches - rule_set={rule_set}]"]
        for match in matches:
            lines.append(f"\n  Rule: {match.rule}")
            for string in match.strings:
                for instance in string.instances:
                    val = instance.matched_data[:50].decode("latin-1", errors="replace")
                    lines.append(f"    0x{instance.offset:08x}: {val!r}")
        return "\n".join(lines)
    except Exception as e:
        return f"[YARA error: {e}]"


def check_packer(binary_path: str, **kwargs) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"

    findings = []

    # Check string signatures
    data = path.read_bytes()
    packer_sigs = {
        "UPX": [b"UPX0", b"UPX1", b"UPX!"],
        "ASPack": [b".aspack"],
        "MPRESS": [b".MPRESS1"],
        "PEtite": [b"petite"],
        "Themida/WinLicense": [b"Themida", b"WinLicense"],
        "Enigma": [b"EnigmaVT"],
        "VMProtect": [b"VMProtect"],
        "ConfuserEx (.NET)": [b"ConfuserEx"],
    }

    for packer, sigs in packer_sigs.items():
        for sig in sigs:
            if sig.lower() in data.lower():
                findings.append(f"  DETECTED: {packer} (signature: {sig!r})")
                break

    # Check entropy
    from rozetta.tools.binary_parsers.entropy import _compute_overall_entropy
    overall_ent = _compute_overall_entropy(data)
    if overall_ent > 7.0:
        findings.append(f"  HIGH ENTROPY: {overall_ent:.3f} - strongly suggests packing/encryption")
    elif overall_ent > 6.5:
        findings.append(f"  ELEVATED ENTROPY: {overall_ent:.3f} - possible packing")

    # Check section names
    try:
        import lief
        binary = lief.parse(binary_path)
        if binary:
            for s in binary.sections:
                name = s.name.strip("\x00")
                if name in ("UPX0", "UPX1", ".UPX0", ".UPX1"):
                    findings.append(f"  UPX section name: {name}")
    except Exception:
        pass

    # Check import count (packed binaries have very few imports)
    try:
        import lief
        binary = lief.parse(binary_path)
        if binary:
            imp_funcs = list(binary.imported_functions)
            if len(imp_funcs) < 5 and len(data) > 10_000:
                findings.append(f"  SUSPICIOUS: Only {len(imp_funcs)} imported functions (packed binaries have few imports)")
    except Exception:
        pass

    if findings:
        return "[Packer detection results]\n" + "\n".join(findings)
    return "[Packer detection] No known packers detected. Binary appears unobfuscated."


def _python_pattern_scan(binary_path: str) -> str:
    """Fallback when yara-python is not installed."""
    data = Path(binary_path).read_bytes()
    lines = ["[Pattern scan (yara-python not installed - using built-in patterns)]"]

    checks = {
        "UPX": [b"UPX0", b"UPX1"],
        "Anti-debug (IsDebuggerPresent)": [b"IsDebuggerPresent"],
        "Anti-debug (ptrace)": [b"ptrace"],
        "Flag format": [b"FLAG{", b"CTF{", b"picoCTF{", b"HTB{"],
        "AES S-box": [bytes([0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5])],
        "Shell": [b"/bin/sh", b"/bin/bash", b"cmd.exe"],
    }

    for label, patterns in checks.items():
        for pat in patterns:
            idx = data.find(pat)
            if idx != -1:
                lines.append(f"  0x{idx:08x}: {label} ({pat!r})")

    return "\n".join(lines) if len(lines) > 1 else "[Pattern scan] No suspicious patterns found."
