"""Set resource limits, then become the command. Runs before the sandbox starts."""

import os
import resource
import sys

FILE_SIZE = 256 * 1024 * 1024
MEMORY = 4 * 1024 * 1024 * 1024
EXTRA_TASKS = 256


def lower(kind, value):
    _, hard = resource.getrlimit(kind)
    if hard != resource.RLIM_INFINITY:
        value = min(value, hard)
    resource.setrlimit(kind, (value, value))


def tasks():
    """Count this user's threads, because Linux counts them against the limit."""
    count = 0
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            if os.stat(f"/proc/{pid}").st_uid == os.getuid():
                count += len(os.listdir(f"/proc/{pid}/task"))
        except OSError:
            pass
    return count


if __name__ == "__main__":
    lower(resource.RLIMIT_CORE, 0)
    lower(resource.RLIMIT_FSIZE, FILE_SIZE)
    lower(resource.RLIMIT_CPU, int(sys.argv[1]))
    if sys.platform == "linux":
        # macOS ignores memory limits, so sandbox.py watches memory there.
        lower(resource.RLIMIT_AS, MEMORY)
        lower(resource.RLIMIT_NPROC, tasks() + EXTRA_TASKS)
    os.execv(sys.argv[2], sys.argv[2:])
