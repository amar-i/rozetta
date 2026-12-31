"""Stop a sandboxed command that uses too much, and everything it started."""

import os
import signal
import subprocess
import sys
from contextlib import suppress

MEMORY = 2 * 1024 * 1024 * 1024
DISK = 512 * 1024 * 1024
ENTRIES = 20_000
PROCESSES = 64


class LimitError(RuntimeError):
    pass


def _ps(*args):
    out = subprocess.run(
        ["/bin/ps", *args], capture_output=True, env={"LC_ALL": "C"}, timeout=5, check=False
    )
    return out.stdout.decode(errors="replace").splitlines()


class Watch:
    def __init__(self, pid, work):
        self.pid, self.work = pid, work
        self.seen = {}  # pid -> start time, so a reused pid is never killed

    def check(self):
        self._disk()
        if sys.platform == "darwin":
            memory = self._processes()
            if memory > MEMORY:
                raise LimitError("Memory limit reached")
            if len(self.seen) > PROCESSES:
                raise LimitError("Process limit reached")

    def _disk(self):
        size = entries = 0
        for folder, folders, files in os.walk(self.work, onerror=lambda _: None):
            entries += len(folders) + len(files)
            for name in files:
                with suppress(OSError):
                    size += os.lstat(os.path.join(folder, name)).st_blocks * 512
            if size > DISK or entries > ENTRIES:
                raise LimitError("Disk limit reached")

    def _processes(self):
        rows = {}
        for line in _ps("-axo", "pid=,ppid=,rss=,lstart="):
            pid, parent, rss, started = line.split(None, 3)
            rows[int(pid)] = (int(parent), int(rss), started)
        family = {p for p, started in self.seen.items() if p in rows and rows[p][2] == started}
        if self.pid in rows:
            family.add(self.pid)
        grew = True
        while grew:
            more = {p for p, row in rows.items() if row[0] in family} - family
            family |= more
            grew = bool(more)
        self.seen = {p: rows[p][2] for p in family}
        return sum(rows[p][1] for p in family) * 1024

    def stop(self):
        """Kill the group, then anything that moved itself out of the group."""
        if sys.platform == "darwin":
            with suppress(subprocess.SubprocessError, ValueError):
                self._processes()
        with suppress(ProcessLookupError, PermissionError):
            os.killpg(self.pid, signal.SIGKILL)
        if sys.platform != "darwin":
            return  # Linux closes the whole process namespace.
        with suppress(subprocess.SubprocessError, ValueError):
            survivors = {
                int(line.split(None, 1)[0])
                for line in _ps("-axEwwo", "pid=,command=")
                if f"TMPDIR={self.work}" in line
            }
            self._processes()
            for pid in (survivors | set(self.seen)) - {self.pid, os.getpid()}:
                with suppress(ProcessLookupError, PermissionError):
                    os.kill(pid, signal.SIGKILL)
