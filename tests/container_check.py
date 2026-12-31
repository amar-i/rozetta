"""Run inside the Docker image by CI. Uses only made-up files."""

import sys
from pathlib import Path

from rozetta.tools.registry import execute_tool

secret = Path.home() / "secret.txt"
secret.write_text("hidden-content")


def script(code):
    return execute_tool("write_and_run_script", {"code": code}, "/bin/true")


checks = {
    "reads the target": "ELF" in script("print(read_binary()[1:4])"),
    "cannot read home": "hidden-content" not in script(f"print(open({str(secret)!r}).read())"),
    "cannot write outside": "WROTE" not in script("open('/tmp/x', 'w').write('x'); print('WROTE')"),
    "has no network": "OPEN" not in script("import socket; socket.socket(); print('OPEN')"),
    "does not run the target": "[BLOCKED]" in execute_tool("run_binary", {}, "/bin/true"),
    "identifies the file": "ELF" in execute_tool("file_info", {}, "/bin/true"),
}
for name, passed in checks.items():
    print("ok  " if passed else "FAIL", name)
sys.exit(not all(checks.values()))
