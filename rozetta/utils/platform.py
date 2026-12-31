"""Platform detection and tool availability checking."""

from __future__ import annotations

import platform
import shutil
from functools import lru_cache


def detect_platform() -> dict:
    return {
        "os": platform.system(),
        "arch": platform.machine(),
        "is_macos": platform.system() == "Darwin",
        "is_linux": platform.system() == "Linux",
        "is_docker": _in_docker(),
        "python_version": platform.python_version(),
    }


def _in_docker() -> bool:
    try:
        with open("/proc/1/cgroup") as f:
            return "docker" in f.read()
    except Exception:
        return False


@lru_cache(maxsize=1)
def detect_available_tools() -> dict:
    """Detect which tools are available on this system. Cached after first call."""
    tools: dict[str, dict] = {}
    plat = detect_platform()

    # Pure-Python tools - always available if packages are installed
    for name, pkg in [
        ("pe_analyze", "pefile"),
        ("elf_analyze", "lief"),
        ("macho_analyze", "lief"),
        ("entropy_analyze", "math"),
        ("write_and_run_script", "builtins"),
        ("yara_scan", "yara"),
        ("emulate_function", "unicorn"),
        ("capstone_disasm", "capstone"),
    ]:
        tools[name] = {"available": _python_available(pkg), "source": "python"}

    # System binaries
    system_tools = [
        ("r2", "radare2"),
        ("rizin", "rizin"),
        ("strings", "strings"),
        ("file", "file"),
        ("xxd", "xxd"),
        ("nm", "nm"),
        ("objdump", "objdump"),
        ("binwalk", "binwalk"),
        ("otool", "otool"),
        ("readelf", "readelf"),
        ("upx", "upx"),
        ("ltrace", "ltrace"),
        ("strace", "strace"),
        ("wine", "wine"),
    ]
    for cmd, name in system_tools:
        path = shutil.which(cmd)
        tools[name] = {
            "available": path is not None,
            "path": path,
            "source": "system",
        }

    # Linux-only tools: mark unavailable on macOS
    if plat["is_macos"]:
        for tool in ("ltrace", "strace"):
            tools[tool]["available"] = False
            tools[tool]["note"] = "Linux only"

    # Check r2 plugins if radare2 is available
    if tools.get("radare2", {}).get("available"):
        tools["r2ghidra"] = {"available": _check_r2_plugin("ghidra"), "source": "r2 plugin"}
        tools["r2dec"] = {"available": True, "source": "r2 plugin"}  # pdc is built-in
    else:
        tools["r2ghidra"] = {"available": False}
        tools["r2dec"] = {"available": False}

    return tools


def _python_available(package: str) -> bool:
    if package in ("math", "builtins"):
        return True
    try:
        __import__(package)
        return True
    except ImportError:
        return False


def _check_r2_plugin(plugin_name: str) -> bool:
    try:
        from rozetta.utils.sandbox import execute
        result = execute(["r2", "-q", "-c", "Ld", "--"], timeout=5)
        return plugin_name.lower() in result.lower()
    except Exception:
        return False


def tool_is_available(name: str) -> bool:
    tools = detect_available_tools()
    entry = tools.get(name, {})
    return entry.get("available", False)


def get_tool_path(name: str) -> str | None:
    tools = detect_available_tools()
    return tools.get(name, {}).get("path")


def available_tools_summary() -> str:
    """Human-readable summary of available tools."""
    tools = detect_available_tools()
    plat = detect_platform()
    lines = [f"Platform: {plat['os']} {plat['arch']}"]
    lines.append("")
    lines.append("Available tools:")
    for name, info in sorted(tools.items()):
        status = "✓" if info.get("available") else "✗"
        note = info.get("note", "")
        src = info.get("source", "")
        path = info.get("path", "")
        detail = path or src or ""
        lines.append(f"  {status} {name:<25} {detail}  {note}")
    return "\n".join(lines)


def available_tools_for_prompt() -> str:
    """Condensed list of available tools for the system prompt."""
    tools = detect_available_tools()
    available = [name for name, info in tools.items() if info.get("available")]
    unavailable = [name for name, info in tools.items() if not info.get("available")]
    lines = ["AVAILABLE: " + ", ".join(sorted(available))]
    if unavailable:
        lines.append("UNAVAILABLE (do not attempt): " + ", ".join(sorted(unavailable)))
    return "\n".join(lines)
