"""Run analysis tools with a private copy of their input."""

import os
import re
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import suppress
from pathlib import Path

from rozetta.core.policy import current

CAP = 256 * 1024
PATH = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin"
PROFILE = """
(version 1)
(deny default)
(allow process-fork sysctl-read)
(allow signal (target self))
(allow file-read-metadata (literal "/") (literal "/private") (literal "/dev") (literal "/var") (literal "/tmp")
 (literal "/etc") (literal "/opt") (literal "/Library") (literal "/Applications"))
(allow file-read* process-exec file-map-executable
 (subpath "/System") (subpath "/usr") (subpath "/bin") (subpath "/sbin")
 (subpath "/opt/homebrew") (subpath "/Library/Frameworks/Python.framework")
 (subpath "/Library/Developer/CommandLineTools") (subpath "/private/var/select")
 (subpath "/Applications/Xcode.app/Contents/Developer")
 (subpath "/private/etc") (subpath "/private/var/db/dyld")
 (subpath "/Library/Apple/usr") (subpath "/private/var/db/oah")
 (subpath (param "PY")) (subpath (param "BASE")))
; Recent macOS versions abort at startup if the root folder cannot be listed.
(allow file-read* (literal "/") (literal "/dev/random") (literal "/dev/urandom"))
(allow file-read* file-write* (literal "/dev/null") (subpath (param "WORK")))
; Homebrew keeps service data, such as databases, under var.
(deny file-read* (subpath "/usr/local/var") (subpath "/opt/homebrew/var"))
(allow mach-lookup (global-name "com.apple.system.logger"))
"""


def confined(cmd, work, run):
    network = current.get().allow_network
    for prefix in (sys.prefix, sys.base_prefix):
        if Path.home().resolve().is_relative_to(Path(prefix).resolve()):
            raise OSError("Unsafe Python prefix for sandbox")
    if sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").is_file():
        profile = PROFILE
        if run:
            profile += '(allow process-exec file-map-executable (subpath (param "WORK")))'
        if network:
            profile += '(allow network-outbound (remote ip "*:*") (literal "/private/var/run/mDNSResponder")) (allow mach-lookup (global-name "com.apple.mDNSResponder"))'
        # Python resolves its own path, so it must see that the parent folders exist. Names only.
        parents = sorted(
            {str(p) for root in (sys.prefix, sys.base_prefix) for p in Path(root).resolve().parents}
        )
        names = "".join(f' (literal (param "UP{i}"))' for i in range(len(parents)))
        profile += f"(allow file-read-metadata{names})"
        return [
            "/usr/bin/sandbox-exec",
            *(arg for i, path in enumerate(parents) for arg in ("-D", f"UP{i}={path}")),
            "-D",
            f"WORK={work}",
            "-D",
            f"PY={Path(sys.prefix).resolve()}",
            "-D",
            f"BASE={Path(sys.base_prefix).resolve()}",
            "-p",
            profile,
            *cmd,
        ]
    if sys.platform == "linux":
        bwrap = shutil.which("bwrap", path=PATH)
        if bwrap:
            args = [bwrap, "--die-with-parent", "--unshare-all", "--cap-drop", "ALL"]
            if network:
                args.append("--share-net")
            for root in dict.fromkeys(
                ["/usr", "/bin", "/lib", "/lib64", "/etc", sys.prefix, sys.base_prefix]
            ):
                if Path(root).exists():
                    args += ["--ro-bind", root, root]
            if not run:
                guard = str(Path(__file__).with_name("container_guard.py").resolve())
                args += ["--ro-bind", guard, "/guard.py"]
                cmd = [sys.executable, "-I", "/guard.py", "noexec", "0", *cmd]
            return [
                *args,
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--bind",
                work,
                work,
                "--chdir",
                work,
                "--",
                *cmd,
            ]
        if os.getenv("ROZETTA_CONTAINER") == "1":
            return [
                sys.executable,
                "-I",
                str(Path(__file__).with_name("container_guard.py")),
                str(int(network)),
                str(int(run)),
                *cmd,
            ]
    raise OSError("Sandbox unavailable. Requires macOS sandbox-exec or Linux bubblewrap.")


def execute(
    cmd, *, target=None, run=False, script=None, challenge="", stdin=None, timeout=30, export=None
):
    tool = Path(cmd[0]).name
    run = (
        run
        or cmd[0] == target
        or tool in {"wine", "wine64", "ltrace", "strace"}
        or (tool in {"r2", "radare2"} and "-d" in cmd)
    )
    if run and not current.get().allow_run_target:
        raise PermissionError(current.get().blocked("run_binary"))
    with (
        tempfile.TemporaryDirectory(prefix="rozetta_") as folder,
        tempfile.TemporaryFile() as source,
    ):
        work = str(Path(folder).resolve())
        env = dict(PATH=PATH, HOME=work, TMPDIR=work, LANG="C", LC_CTYPE="UTF-8")
        if target:
            copy = Path(work) / "target"
            if not Path(target).is_file():
                raise OSError("Expected a regular target file")
            shutil.copyfile(target, copy)
            copy.chmod(0o700 if run else 0o600)
            cmd = [str(copy) if arg == target else arg for arg in cmd]
            env["BINARY_PATH"] = str(copy)
        if script is not None:
            Path(work, "script.py").write_text(script)
            env["CHALLENGE_TEXT"] = challenge[:60000]
        if tool in {"r2", "radare2"} and cmd[0] != str(Path(work, "target")):
            if (
                not run
                and not current.get().allow_run_target
                and any(
                    re.search(r"(?:^|[;\n])\s*(?:ood|doo|d[cbsr]|o\s+dbg://)", arg)
                    for arg in cmd[1:]
                )
            ):
                raise PermissionError(current.get().blocked("debugger"))
            cmd = [cmd[0], "-N", "-e", "log.level=1", "-e", "scr.color=0", *cmd[1:]]
        if stdin:
            source.write(stdin.encode())
            source.seek(0)
        deadline = time.monotonic() + min(180, max(0.1, float(timeout)))
        args = confined(cmd, work, run)
        with subprocess.Popen(
            args,
            cwd=work,
            env=env,
            start_new_session=True,
            stdin=source,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        ) as proc:
            data = bytearray()
            try:
                with selectors.DefaultSelector() as sel:
                    sel.register(proc.stdout, selectors.EVENT_READ)
                    while len(data) < CAP:
                        if time.monotonic() >= deadline or not sel.select(
                            deadline - time.monotonic()
                        ):
                            raise TimeoutError("Sandbox timed out")
                        chunk = os.read(proc.stdout.fileno(), min(16384, CAP - len(data)))
                        if not chunk:
                            break
                        data.extend(chunk)
                if len(data) == CAP:
                    data.extend(b"\n[Output capped]")
                else:
                    proc.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                raise TimeoutError("Sandbox timed out") from None
            finally:
                with suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
        if export and proc.returncode == 0:
            import stat

            fd = os.open(copy, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as src:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise OSError("Invalid output")
                with export.open("xb") as dest:
                    dest.write(src.read(50 * 1024 * 1024))
        text = data.decode(errors="replace")
        if "Traceback (most recent call last):" in text:
            text = text.splitlines()[-1]
        if proc.returncode:
            return f"[ERROR] Exit {proc.returncode}: {text}"
        return text
