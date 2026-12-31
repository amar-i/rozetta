"""Run a whole tool, including its file parser, inside the sandbox.

Libraries such as LIEF and YARA read hostile bytes. A bug in one of them must not
give a file control of the main process, which holds the API keys.
"""

import json
import sys
from pathlib import Path

BOXED = {
    "file_info", "strings_extract", "parse_headers", "list_imports", "list_exports",
    "list_sections", "list_functions", "disassemble", "decompile", "hex_dump", "search_bytes",
    "search_crypto_constants", "xrefs_to", "xrefs_from", "r2_command", "yara_scan",
    "entropy_analyze", "pe_analyze", "elf_analyze", "macho_analyze", "emulate_function",
    "binwalk_scan", "check_packer",
}  # fmt: skip
PACKAGE = Path(__file__).resolve().parents[1]

BOOT = """
import importlib.util, json, os, sys
sys.dont_write_bytecode = True
package, name, arguments = json.loads({payload!r})
spec = importlib.util.spec_from_file_location(
    "rozetta", package + "/__init__.py", submodule_search_locations=[package])
module = importlib.util.module_from_spec(spec)
sys.modules["rozetta"] = module
spec.loader.exec_module(module)
from rozetta.utils import sandbox
sandbox.INSIDE = True
from rozetta.tools.registry import call
print(call(name, arguments, os.environ["BINARY_PATH"]))
"""


def run(name: str, arguments: dict, binary_path: str) -> str:
    from rozetta.utils.sandbox import execute

    path = Path(binary_path)
    if not path.is_file():
        return f"[ERROR] File not found: {binary_path}"
    script = BOOT.format(payload=json.dumps([str(PACKAGE), name, arguments]))
    return execute(
        [sys.executable, "-I", "script.py"],
        target=binary_path,
        script=script,
        read=PACKAGE,
        network=False,
        timeout=120,
    ).rstrip("\n")
