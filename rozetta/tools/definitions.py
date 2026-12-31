"""All tool schemas in unified format (Anthropic-style input_schema)."""

from __future__ import annotations

TOOL_DEFINITIONS: list[dict] = [
    # ── Static Analysis ──────────────────────────────────────────────────────
    {
        "name": "file_info",
        "description": "Identify binary type, architecture, endianness, compiler, and format (PE/ELF/Mach-O). Always run this first.",
        "input_schema": {
            "type": "object",
            "properties": {},
            "required": [],
        },
    },
    {
        "name": "strings_extract",
        "description": "Extract printable strings from the binary. Returns strings with their offsets.",
        "input_schema": {
            "type": "object",
            "properties": {
                "min_length": {"type": "integer", "description": "Minimum string length (default 6)", "default": 6},
                "encoding": {"type": "string", "description": "Encoding: ascii, unicode, or both (default: both)", "default": "both"},
                "section": {"type": "string", "description": "Limit to a specific section name (optional)"},
            },
            "required": [],
        },
    },
    {
        "name": "parse_headers",
        "description": "Parse PE/ELF/Mach-O headers using lief (pure Python). Returns format-specific header fields.",
        "input_schema": {
            "type": "object",
            "properties": {},
            "required": [],
        },
    },
    {
        "name": "list_imports",
        "description": "List imported libraries and functions. Critical for understanding binary behavior.",
        "input_schema": {
            "type": "object",
            "properties": {},
            "required": [],
        },
    },
    {
        "name": "list_exports",
        "description": "List exported functions and their addresses.",
        "input_schema": {
            "type": "object",
            "properties": {},
            "required": [],
        },
    },
    {
        "name": "list_sections",
        "description": "List all sections/segments with names, sizes, permissions, virtual addresses, and entropy per section.",
        "input_schema": {
            "type": "object",
            "properties": {},
            "required": [],
        },
    },
    {
        "name": "list_functions",
        "description": "List all detected functions with names and addresses via radare2 analysis.",
        "input_schema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "description": "Max functions to return (default 100)"},
            },
            "required": [],
        },
    },
    {
        "name": "disassemble",
        "description": "Disassemble a specific function or address range. Use function name or hex address.",
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Function name (e.g. 'main', 'check_password') or hex address (e.g. '0x401000')"},
                "num_instructions": {"type": "integer", "description": "Max instructions to disassemble (default 80)"},
                "context": {"type": "string", "description": "Extra context or question about this function (for logging purposes)"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "decompile",
        "description": "Decompile a function to pseudo-C code using r2dec or r2ghidra. Much faster to read than assembly.",
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Function name or hex address"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "hex_dump",
        "description": "Show hex dump at a specific file offset or virtual address.",
        "input_schema": {
            "type": "object",
            "properties": {
                "offset": {"type": "string", "description": "File offset (decimal or 0x hex) or section name"},
                "length": {"type": "integer", "description": "Number of bytes to dump (default 256)"},
            },
            "required": ["offset"],
        },
    },
    {
        "name": "search_bytes",
        "description": "Search for a hex byte pattern or ASCII string throughout the binary.",
        "input_schema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string", "description": "Hex pattern (e.g. '4d5a' for MZ) or /text/ (e.g. '/FLAG{/')"},
                "max_results": {"type": "integer", "description": "Max results to return (default 20)"},
            },
            "required": ["pattern"],
        },
    },
    {
        "name": "search_crypto_constants",
        "description": "Scan for known cryptographic constants (MD5, SHA-1, AES S-box, etc.) to identify crypto algorithms.",
        "input_schema": {
            "type": "object",
            "properties": {},
            "required": [],
        },
    },
    {
        "name": "xrefs_to",
        "description": "Find all code locations that reference (call or jump to) a given address or function.",
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Function name or hex address"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "xrefs_from",
        "description": "Find all addresses that a given function references (calls, data references).",
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Function name or hex address"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "r2_command",
        "description": "Run an arbitrary radare2 command. Use for specialized analysis not covered by other tools. Example: 'afl', 'pdf @ main', 'iz', 'iS', 'px 32 @ 0x1000'.",
        "input_schema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "radare2 command to execute"},
                "analyze_first": {"type": "boolean", "description": "Run 'aaa' analysis first (needed for function names). Default false for speed.", "default": False},
            },
            "required": ["command"],
        },
    },
    {
        "name": "yara_scan",
        "description": "Scan binary with built-in YARA rules for packers, crypto routines, anti-debug tricks, and malware families.",
        "input_schema": {
            "type": "object",
            "properties": {
                "rule_set": {"type": "string", "description": "Rule set to use: 'all', 'packers', 'crypto', 'antidebug', 'strings' (default: all)"},
            },
            "required": [],
        },
    },
    {
        "name": "entropy_analyze",
        "description": "Calculate entropy per section and overall. High entropy (>7.0) indicates packing, encryption, or compression.",
        "input_schema": {
            "type": "object",
            "properties": {},
            "required": [],
        },
    },
    # ── Pure Python Binary Analysis ──────────────────────────────────────────
    {
        "name": "pe_analyze",
        "description": "Deep PE (Windows executable) analysis via pefile: imports, exports, resources, timestamps, debug info, overlay, TLS callbacks, rich header. Works without subprocess tools.",
        "input_schema": {
            "type": "object",
            "properties": {
                "include_resources": {"type": "boolean", "description": "Include resource directory analysis (default true)"},
                "include_overlay": {"type": "boolean", "description": "Check for and analyze overlay data (default true)"},
            },
            "required": [],
        },
    },
    {
        "name": "elf_analyze",
        "description": "ELF binary analysis via lief: segments, symbols, relocations, notes, dynamic entries, GNU hash. Works without subprocess tools.",
        "input_schema": {
            "type": "object",
            "properties": {},
            "required": [],
        },
    },
    {
        "name": "macho_analyze",
        "description": "Mach-O binary analysis via lief: load commands, segments, symbols, code signature, dylib dependencies.",
        "input_schema": {
            "type": "object",
            "properties": {},
            "required": [],
        },
    },
    # ── Dynamic Analysis ─────────────────────────────────────────────────────
    {
        "name": "run_binary",
        "description": "Execute the binary with optional arguments and stdin. Sandboxed with timeout. WARNING: Only run on Linux or in Docker. On macOS, ELF binaries cannot run.",
        "input_schema": {
            "type": "object",
            "properties": {
                "args": {"type": "array", "items": {"type": "string"}, "description": "Command-line arguments to pass"},
                "stdin": {"type": "string", "description": "Input to feed via stdin"},
                "timeout": {"type": "integer", "description": "Execution timeout in seconds (default 10)"},
            },
            "required": [],
        },
    },
    {
        "name": "ltrace_trace",
        "description": "Trace library function calls made by the binary (Linux only). Shows what libc/library functions are called with what arguments.",
        "input_schema": {
            "type": "object",
            "properties": {
                "args": {"type": "array", "items": {"type": "string"}, "description": "Arguments to pass to binary"},
                "stdin": {"type": "string", "description": "stdin input"},
                "timeout": {"type": "integer", "description": "Timeout in seconds (default 15)"},
            },
            "required": [],
        },
    },
    {
        "name": "strace_trace",
        "description": "Trace system calls made by the binary (Linux only). Shows all kernel calls (open, read, write, etc.).",
        "input_schema": {
            "type": "object",
            "properties": {
                "args": {"type": "array", "items": {"type": "string"}, "description": "Arguments to pass to binary"},
                "stdin": {"type": "string", "description": "stdin input"},
                "timeout": {"type": "integer", "description": "Timeout in seconds (default 15)"},
            },
            "required": [],
        },
    },
    {
        "name": "emulate_function",
        "description": "Emulate a function using Unicorn engine without actually running the binary. Safe, cross-platform. Good for crypto routines, decoding stubs.",
        "input_schema": {
            "type": "object",
            "properties": {
                "address": {"type": "string", "description": "Function address to emulate (hex, e.g. '0x401000')"},
                "arch": {"type": "string", "description": "Architecture: x86, x86_64, arm, arm64 (auto-detected if omitted)"},
                "max_instructions": {"type": "integer", "description": "Max instructions to emulate (default 1000)"},
                "registers": {"type": "object", "description": "Initial register values as {reg_name: value}"},
            },
            "required": ["address"],
        },
    },
    # ── Scripting ────────────────────────────────────────────────────────────
    {
        "name": "write_and_run_script",
        "description": (
            "Write and execute a Python script for custom analysis. "
            "The script has access to: BINARY_PATH env var, pefile, lief, capstone, struct, base64, "
            "hashlib, itertools, binascii, re, json, z3 (if installed), socket, paramiko (for SSH), "
            "and all stdlib modules. Print results to stdout. "
            "This is your most powerful tool - use it for: decoding/XOR/crypto, brute forcing, "
            "constraint solving (z3), and full dynamic protocol scripting (dynamic math quiz, "
            "proof-of-work, per-connection random challenge - use socket or paramiko inline)."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "Complete Python script to execute. Use print() for output. BINARY_PATH is set in os.environ."},
                "description": {"type": "string", "description": "What this script does (for logging)"},
            },
            "required": ["code"],
        },
    },
    {
        "name": "ssh_exec",
        "description": (
            "SSH into a remote host and run one or more shell commands, capturing full output. "
            "Use this whenever a service requires SSH (you see 'SSH-2.0-OpenSSH' on tcp_connect, "
            "or the challenge says to use ssh/scp). Supports password and private-key auth. "
            "Allocates a PTY so interactive binaries work correctly.\n\n"
            "For interactive binaries that prompt for input (e.g. a password check inside the binary), "
            "use `send_inputs`: a list of strings to type in sequence, one per prompt. "
            "Example: commands=['./bypassme.bin'], send_inputs=['s3cr3tpassword'] will run the binary "
            "and send the password when prompted. Each input is sent after a short pause to collect output."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "Remote hostname or IP"},
                "port": {"type": "integer", "description": "SSH port (default 22)"},
                "username": {"type": "string", "description": "SSH username"},
                "password": {"type": "string", "description": "SSH password (use if no private key)"},
                "private_key": {"type": "string", "description": "PEM-encoded private key string (alternative to password)"},
                "commands": {
                    "oneOf": [
                        {"type": "string", "description": "Single shell command to run"},
                        {"type": "array", "items": {"type": "string"}, "description": "Multiple commands to run in sequence"},
                    ],
                    "description": "Command(s) to execute after connecting",
                },
                "send_inputs": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": (
                        "List of strings to send as interactive input to the running binary, in order. "
                        "Use this when the binary prompts for passwords or answers at runtime. "
                        "Only applied to the last command in the list. "
                        "Example: send_inputs=['s3cr3t'] types that password when the binary prompts. "
                        "For DYNAMIC challenges (math quiz, proof-of-work) where inputs depend on the "
                        "server's output, use write_and_run_script with embedded paramiko instead."
                    ),
                },
                "download": {
                    "type": "string",
                    "description": (
                        "Remote file path to SFTP-download to the session folder before running commands. "
                        "Use this when the binary is only on the server and you need to analyze it locally "
                        "with rozetta tools (strings_extract, disassemble, decompile, etc.). "
                        "Example: download='./bypassme.bin' fetches the binary and reports its local path."
                    ),
                },
                "timeout": {"type": "number", "description": "Total session timeout seconds (default 30)"},
            },
            "required": ["host", "username", "commands"],
        },
    },
    {
        "name": "tcp_connect",
        "description": "Connect to a remote TCP service like `nc host port`, optionally send input, and capture output. Useful for picoCTF-style remote instances. NOTE: if the server returns 'SSH-2.0-OpenSSH', use ssh_exec instead - raw TCP cannot speak SSH.",
        "input_schema": {
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "Remote host"},
                "port": {"type": "integer", "description": "Remote TCP port"},
                "send": {"type": "string", "description": "Input to send after connecting"},
                "timeout": {"type": "integer", "description": "Timeout seconds, default 10"},
                "use_tls": {"type": "boolean", "description": "Use TLS, default false"},
            },
            "required": ["host", "port"],
        },
    },
    {
        "name": "tcp_probe",
        "description": "Try multiple candidate text inputs against a remote TCP service, reconnecting for each candidate. Useful for safe CTF probing.",
        "input_schema": {
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "Remote host"},
                "port": {"type": "integer", "description": "Remote TCP port"},
                "candidates": {"type": "array", "items": {"type": "string"}, "description": "Candidate inputs to try"},
                "timeout": {"type": "integer", "description": "Timeout per connection, default 5"},
                "use_tls": {"type": "boolean", "description": "Use TLS, default false"},
                "max_candidates": {"type": "integer", "description": "Maximum candidates to try, default 20"},
            },
            "required": ["host", "port", "candidates"],
        },
    },
    {
        "name": "fetch_url",
        "description": "Fetch source code or challenge content from an HTTP(S) URL, optionally saving it in the session folder.",
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "HTTP or HTTPS URL"},
                "timeout": {"type": "integer", "description": "Timeout seconds, default 15"},
                "max_bytes": {"type": "integer", "description": "Maximum bytes to read, default 200000"},
                "save": {"type": "boolean", "description": "Save fetched content locally"},
            },
            "required": ["url"],
        },
    },
    # ── Utility ──────────────────────────────────────────────────────────────
    {
        "name": "binwalk_scan",
        "description": "Scan for embedded files, file signatures, entropy visualization, and compressed data using binwalk.",
        "input_schema": {
            "type": "object",
            "properties": {
                "entropy": {"type": "boolean", "description": "Include entropy visualization (default false)"},
            },
            "required": [],
        },
    },
    {
        "name": "check_packer",
        "description": "Quick packer detection: checks for UPX, ASPack, Themida, MPRESS, and other common packers via signatures and entropy.",
        "input_schema": {
            "type": "object",
            "properties": {},
            "required": [],
        },
    },
    {
        "name": "unpack_upx",
        "description": "Attempt UPX unpacking on the binary. Creates an unpacked copy for further analysis.",
        "input_schema": {
            "type": "object",
            "properties": {},
            "required": [],
        },
    },
    {
        "name": "patch_bytes",
        "description": "Patch bytes at a file offset (for analysis purposes - creates a patched copy, does not modify original). Useful for bypassing anti-debug checks or NOP-ing out comparisons.",
        "input_schema": {
            "type": "object",
            "properties": {
                "offset": {"type": "string", "description": "File offset in hex (e.g. '0x1234') or decimal"},
                "bytes": {"type": "string", "description": "Replacement bytes as hex string (e.g. '9090' for 2 NOPs)"},
            },
            "required": ["offset", "bytes"],
        },
    },
    # ── Solution ─────────────────────────────────────────────────────────────
    {
        "name": "submit_solution",
        "description": "Submit the final solution. Only call this when confident. Include the exact flag/password/answer and a clear explanation of how you found it.",
        "input_schema": {
            "type": "object",
            "properties": {
                "solution": {"type": "string", "description": "The exact flag, password, or answer"},
                "explanation": {"type": "string", "description": "Step-by-step explanation of how you found the solution"},
                "confidence": {"type": "string", "description": "Confidence level: high, medium, low", "enum": ["high", "medium", "low"]},
            },
            "required": ["solution", "explanation"],
        },
    },
]


def get_tool_names() -> list[str]:
    return [t["name"] for t in TOOL_DEFINITIONS]


def get_tool_by_name(name: str) -> dict | None:
    for t in TOOL_DEFINITIONS:
        if t["name"] == name:
            return t
    return None
