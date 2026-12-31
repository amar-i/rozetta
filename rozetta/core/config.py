"""Configuration management for ROZETTA."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from uuid import uuid4

from rozetta.core.policy import Policy, current
from rozetta.utils.files import home, private_home


@dataclass
class Config:
    # LLM
    provider: str = "anthropic"
    model: str | None = None
    openai_api_key: str | None = None
    anthropic_api_key: str | None = None
    temperature: float = 0.1
    max_tokens: int = 4096

    policy: Policy = field(default_factory=current.get)
    session_id: str = field(default_factory=lambda: str(uuid4()))

    # Agent
    max_steps: int = 50
    context_budget: int = 600_000
    tool_timeout: int = 30
    max_output_per_tool: int = 6000

    # Knowledge
    use_knowledge_base: bool = True
    knowledge_dir: str = field(default_factory=lambda: str(home() / "knowledge"))
    max_knowledge_entries: int = 5

    # Training
    log_attempts: bool = True
    attempt_log_dir: str = field(default_factory=lambda: str(home() / "attempts"))

    # Display
    verbose: bool = False
    color: bool = True

    def __post_init__(self):
        # Resolve API keys from environment if not set
        if not self.openai_api_key:
            self.openai_api_key = os.environ.get("OPENAI_API_KEY", "")
        if not self.anthropic_api_key:
            self.anthropic_api_key = os.environ.get("ANTHROPIC_API_KEY", "")

        # Expand home dirs
        self.knowledge_dir = str(Path(self.knowledge_dir).expanduser())
        self.attempt_log_dir = str(Path(self.attempt_log_dir).expanduser())

    @classmethod
    def load(cls, **overrides) -> Config:
        """Load config: defaults → file → env → overrides."""
        cfg = cls()

        # Load from ~/.rozetta/config.json
        config_file = private_home() / "config.json"
        if config_file.exists():
            try:
                data = json.loads(config_file.read_text())
                for k, v in data.items():
                    if k not in {"policy", "session_id"} and hasattr(cfg, k):
                        setattr(cfg, k, v)
            except Exception:
                pass

        # Apply CLI/programmatic overrides
        for k, v in overrides.items():
            if v is not None and hasattr(cfg, k):
                setattr(cfg, k, v)

        # Re-run post_init to resolve env vars after overrides
        cfg.__post_init__()
        return cfg

    def save(self):
        """Persist config to ~/.rozetta/config.json."""
        config_file = private_home() / "config.json"
        config_file.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "provider": self.provider,
            "model": self.model,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "max_steps": self.max_steps,
            "tool_timeout": self.tool_timeout,
            "use_knowledge_base": self.use_knowledge_base,
            "log_attempts": self.log_attempts,
            "verbose": self.verbose,
            "color": self.color,
        }
        config_file.write_text(json.dumps(data, indent=2))

    def as_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if not k.endswith("_key") and k != "policy"}
