"""The practice programs must accept their published answer and hide it as promised."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from rozetta.training.scorer import score_submission

FOLDERS = sorted(p.parent for p in Path("challenges").glob("*/source.c"))
READABLE = {"01_plaintext", "06_pe_crackme"}  # The flag is meant to be a plain string here.


@pytest.mark.parametrize("folder", FOLDERS, ids=lambda p: p.name)
def test_answer(folder, tmp_path):
    solution = json.loads((folder / "solution.json").read_text())
    assert (folder / "description.txt").read_text().strip()
    if folder.name == "06_pe_crackme":
        assert solution["accepts"] in (folder / "source.c").read_text()
        return
    binary = tmp_path / "binary"
    built = shutil.which("cc") and not subprocess.run(
        ["cc", folder / "source.c", "-o", binary], capture_output=True
    ).returncode
    if not built:
        pytest.skip("Needs a working C compiler")

    def answer(text):
        return subprocess.run(
            [binary], input=text + "\n", capture_output=True, text=True, timeout=10
        ).stdout

    right, wrong = answer(solution["accepts"]), answer("FLAG{wrong}")
    assert "Correct" in right or solution["flag"] in right
    assert "Correct" not in wrong and solution["flag"] not in wrong
    if folder.name not in READABLE:
        assert solution["flag"].encode() not in binary.read_bytes()
    if trap := solution.get("trap"):
        assert trap.encode() in binary.read_bytes()
        assert "Correct" not in answer(trap)


def test_scoring():
    assert score_submission("The flag is FLAG{a}.", "FLAG{a}").correct
    assert not score_submission("FLAG{a} or FLAG{b}", "FLAG{a}").correct
    assert not score_submission("FLAG{b}", "FLAG{a}").correct
