import os
import unicodedata
from pathlib import Path
from uuid import uuid4

from rozetta.core.policy import session_id

LIMIT = 50 * 1024 * 1024


def home():
    return Path(os.environ.get("ROZETTA_HOME") or Path.home() / ".rozetta").expanduser().absolute()


def private_home():
    root = home()
    root.mkdir(mode=0o700, exist_ok=True, parents=True)
    root.chmod(0o700)
    return root


def safe_name(name):
    name = name.replace("\\", "/").split("/")[-1]
    clean = "".join(c for c in name if not unicodedata.category(c).startswith("C"))
    return clean.encode()[:180].decode(errors="ignore").strip(" .") or "file"


def artifact(name):
    folder = private_home() / "files" / (session_id.get() or str(uuid4()))
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    return folder / f"{uuid4()}_{safe_name(name)}"
