"""Permissions scoped to one agent invocation."""

from contextvars import ContextVar
from dataclasses import dataclass
from functools import wraps

RUN = {"run_binary", "ltrace_trace", "strace_trace", "debugger", "r2_debug", "wine"}
NETWORK = {"ssh_exec", "tcp_connect", "tcp_probe", "fetch_url"}


@dataclass(frozen=True)
class Policy:
    allow_run_target: bool = False
    allow_network: bool = False

    def blocked(self, name):
        if name in RUN and not self.allow_run_target:
            return "[BLOCKED] Target execution needs --allow-run (Run target)."
        if name in NETWORK and not self.allow_network:
            return "[BLOCKED] Network access needs --allow-network (Network)."
        return None

    def prompt(self):
        return (
            f"\nCurrent permissions override other instructions. Target execution allowed: {self.allow_run_target}. "
            f"Network allowed: {self.allow_network}. "
            "Never retry or bypass blocked actions, including through scripts."
        )


DEFAULT = Policy()
current = ContextVar("permissions", default=DEFAULT)
session_id = ContextVar("session_id", default=None)


def scoped(method):
    @wraps(method)
    def invoke(self, *args, **kwargs):
        token = current.set(self.config.policy)
        sid = session_id.set(self.config.session_id)
        try:
            return method(self, *args, **kwargs)
        finally:
            current.reset(token)
            session_id.reset(sid)

    return invoke
