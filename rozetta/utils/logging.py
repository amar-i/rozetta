"""Structured logging for ROZETTA."""

from __future__ import annotations

import json
import logging
import os
import sys
from datetime import UTC, datetime
from pathlib import Path


def setup_logging(verbose: bool = False, log_file: str = None) -> logging.Logger:
    level = logging.DEBUG if verbose else logging.WARNING
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stderr)]

    if log_file:
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(log_file))

    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
        handlers=handlers,
    )
    return logging.getLogger("rozetta")


def log_event(log_dir: str, event: dict) -> None:
    """Append a JSON event to a JSONL log file."""
    try:
        path = Path(log_dir)
        path.mkdir(parents=True, exist_ok=True)
        today = datetime.now(UTC).strftime("%Y%m%d")
        log_file = path / f"rozetta_{today}.jsonl"
        fd = os.open(log_file, os.O_APPEND | os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "a") as f:
            os.fchmod(fd, 0o600)
            event["_ts"] = datetime.now(UTC).isoformat()
            f.write(json.dumps(event) + "\n")
    except Exception:
        pass
