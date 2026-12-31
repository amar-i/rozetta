import os
import sys
import tempfile
from pathlib import Path

import pytest

# Isolate module-level stores before collection.
_home = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
os.environ.update(HOME=_home.name, ROZETTA_HOME=str(Path(_home.name) / "state"))
for name in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "ROZETTA_TOKEN"):
    os.environ.pop(name, None)


@pytest.fixture(scope="session")
def sandbox_available():
    if sys.platform == "darwin":
        import subprocess
        probe = subprocess.run(
            ["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true"],
            capture_output=True, check=False, env={}, timeout=5)
        if b"sandbox_apply: Operation not permitted" in probe.stderr:
            pytest.skip("Host forbids nested sandbox-exec")
        assert probe.returncode == 0
