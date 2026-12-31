"""Tool registry - maps tool names to implementations."""

from __future__ import annotations

from rozetta.tools.definitions import TOOL_DEFINITIONS


class ToolRegistry:
    """Registry facade for available tool schemas and execution."""

    def __init__(self, binary_path: str | None = None):
        self.binary_path = binary_path

    def get_definitions(self) -> list[dict]:
        return get_available_tool_definitions()

    def names(self) -> list[str]:
        return [tool["name"] for tool in self.get_definitions()]

    def has_tool(self, name: str) -> bool:
        return any(tool["name"] == name for tool in self.get_definitions())

    def execute(self, name: str, arguments: dict | None = None, binary_path: str | None = None) -> str:
        from rozetta.core.policy import NETWORK, current
        if reason := current.get().blocked(name):
            return reason
        target = binary_path or self.binary_path
        if not target and name not in NETWORK:
            return "[ERROR] No binary path supplied for tool execution."
        return execute_tool(name, arguments or {}, target or "")


def _submit_passthrough(binary_path: str, **kwargs) -> str:
    return "Solution submitted."


def execute_tool(name: str, arguments: dict, binary_path: str) -> str:
    """Execute a tool by name with the given arguments."""
    from rozetta.core.policy import current
    if reason := current.get().blocked(name):
        return reason
    from rozetta.tools import boxed
    from rozetta.utils import sandbox

    if name in boxed.BOXED and not sandbox.INSIDE:
        try:
            return boxed.run(name, arguments, binary_path)
        except Exception as e:
            return f"[ERROR] Tool {name} failed: {type(e).__name__}: {e}"
    return call(name, arguments, binary_path)


def call(name: str, arguments: dict, binary_path: str) -> str:
    """Run a tool in this process."""
    impl = _get_impl(name)
    if impl is None:
        return f"[ERROR] Unknown tool: {name}"
    try:
        return impl(binary_path=binary_path, **arguments)
    except TypeError as e:
        return f"[ERROR] Tool argument error for {name}: {e}"
    except Exception as e:
        return f"[ERROR] Tool {name} failed: {type(e).__name__}: {e}"


def _get_impl(name: str):
    """Lazy-load tool implementation to avoid import errors at startup."""
    if name == "submit_solution":
        return _submit_passthrough

    try:
        if name == "file_info":
            from rozetta.tools.static.file_info import run
        elif name == "strings_extract":
            from rozetta.tools.static.strings_tool import run
        elif name == "parse_headers":
            from rozetta.tools.static.headers import run
        elif name == "list_imports":
            from rozetta.tools.static.imports_exports import list_imports as run
        elif name == "list_exports":
            from rozetta.tools.static.imports_exports import list_exports as run
        elif name == "list_sections":
            from rozetta.tools.static.sections import run
        elif name == "list_functions":
            from rozetta.tools.static.symbols import list_functions as run
        elif name == "disassemble":
            from rozetta.tools.static.disasm import run
        elif name == "decompile":
            from rozetta.tools.static.decompile import run
        elif name == "hex_dump":
            from rozetta.tools.static.hex_dump import run
        elif name == "search_bytes":
            from rozetta.tools.static.search import run
        elif name == "search_crypto_constants":
            from rozetta.tools.static.search import search_crypto as run
        elif name == "xrefs_to":
            from rozetta.tools.static.xrefs import xrefs_to as run
        elif name == "xrefs_from":
            from rozetta.tools.static.xrefs import xrefs_from as run
        elif name == "r2_command":
            from rozetta.tools.r2_command import run
        elif name == "yara_scan":
            from rozetta.tools.static.yara_scan import run
        elif name == "entropy_analyze":
            from rozetta.tools.binary_parsers.entropy import run
        elif name == "pe_analyze":
            from rozetta.tools.binary_parsers.pe_analyzer import run
        elif name == "elf_analyze":
            from rozetta.tools.binary_parsers.elf_analyzer import run
        elif name == "macho_analyze":
            from rozetta.tools.binary_parsers.macho_analyzer import run
        elif name in {"r2_debug", "debugger"}:
            from rozetta.tools.dynamic.debugger import run
        elif name == "run_binary":
            from rozetta.tools.dynamic.run_binary import run
        elif name == "ltrace_trace":
            from rozetta.tools.dynamic.ltrace_tool import run
        elif name == "strace_trace":
            from rozetta.tools.dynamic.strace_tool import run
        elif name == "emulate_function":
            from rozetta.tools.dynamic.emulate import run
        elif name == "write_and_run_script":
            from rozetta.tools.scripting.python_runner import run
        elif name == "ssh_exec":
            from rozetta.tools.network import ssh_exec as run
        elif name == "tcp_connect":
            from rozetta.tools.network import tcp_connect as run
        elif name == "tcp_probe":
            from rozetta.tools.network import tcp_probe as run
        elif name == "fetch_url":
            from rozetta.tools.network import fetch_url as run
        elif name == "binwalk_scan":
            from rozetta.tools.static.search import binwalk_scan as run
        elif name == "check_packer":
            from rozetta.tools.static.yara_scan import check_packer as run
        elif name == "unpack_upx":
            from rozetta.tools.static.disasm import unpack_upx as run
        elif name == "patch_bytes":
            from rozetta.tools.static.hex_dump import patch_bytes as run
        else:
            return None
        return run
    except ImportError as e:
        message = str(e)
        def error_fn(binary_path: str, **kwargs):
            return f"[ERROR] Tool '{name}' has missing dependency: {message}"
        return error_fn


def get_available_tool_definitions() -> list[dict]:
    return TOOL_DEFINITIONS
