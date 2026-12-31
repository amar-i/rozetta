"""Session state, history, and context management."""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path


@dataclass
class Session:
    """Holds all state for a single analysis session."""
    session_id: str
    binary_path: str
    goal: str
    provider_name: str
    model_name: str
    started_at: float = field(default_factory=time.time)

    messages: list[dict] = field(default_factory=list)
    tool_log: list[dict] = field(default_factory=list)
    step_count: int = 0
    solved: bool = False
    solution: str | None = None
    solution_explanation: str | None = None
    error: str | None = None

    def elapsed(self) -> float:
        return time.time() - self.started_at

    def add_tool_call(self, step: int, tool: str, arguments: dict, output: str, output_len: int):
        self.tool_log.append({
            "step": step,
            "tool": tool,
            "arguments": {} if tool == "ssh_exec" else arguments,
            "output_preview": output[:500],
            "output_length": output_len,
            "elapsed": self.elapsed(),
        })

    def to_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "binary_path": self.binary_path,
            "goal": self.goal,
            "provider": self.provider_name,
            "model": self.model_name,
            "started_at": datetime.fromtimestamp(self.started_at, tz=UTC).isoformat(),
            "duration_seconds": self.elapsed(),
            "solved": self.solved,
            "solution": self.solution,
            "solution_explanation": self.solution_explanation,
            "steps": self.step_count,
            "tools_used": list({entry["tool"] for entry in self.tool_log}),
            "tool_log": self.tool_log,
            "messages": self.messages,   # full conversation - needed for fine-tuning
            "error": self.error,
        }

    def save(self, log_dir: str) -> str:
        """Save session to JSONL attempt log. Returns the path."""
        path = Path(log_dir)
        path.mkdir(parents=True, exist_ok=True)
        today = datetime.now(UTC).strftime("%Y%m%d")
        log_file = path / f"attempts_{today}.jsonl"
        fd = os.open(log_file, os.O_APPEND | os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "a") as f:
            os.fchmod(fd, 0o600)
            record = json.dumps(self.to_dict())
            for key in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "ROZETTA_TOKEN"):
                if value := os.getenv(key):
                    record = record.replace(json.dumps(value)[1:-1], "[redacted]")
            f.write(record + "\n")
        return str(log_file)


def make_session_id() -> str:
    ts = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    import random
    suffix = "".join(random.choices("abcdefghijklmnopqrstuvwxyz", k=4))
    return f"rozetta_{ts}_{suffix}"
