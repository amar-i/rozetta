"""Require Linux Landlock and seccomp before executing a container tool."""

import ctypes as c
import os
import sys


def guard(network, run, noexec, read):
    libc = c.CDLL(None, use_errno=True)

    def check(code):
        if code < 0:
            raise OSError(c.get_errno(), "Sandbox setup failed")
        return code

    if libc.syscall(444, 0, 0, 1) < 3:
        raise OSError("Container requires Landlock ABI 3")
    check(libc.prctl(38, 1, 0, 0, 0))
    rights = c.c_uint64(1 if noexec else (1 << 15) - 1)
    rules = check(libc.syscall(444, c.byref(rights), 8, 0))

    def allow(path, mask):
        fd = check(os.open(path, os.O_PATH))
        entry = (c.c_uint64 * 2)(mask, fd)
        check(libc.syscall(445, rules, 1, c.byref(entry), 0))
        os.close(fd)

    for path in ("/usr", "/bin", "/lib", "/lib64", "/etc", sys.prefix, sys.base_prefix):
        if os.path.exists(path):
            allow(path, 1 if noexec else 13)
    if read and not noexec:
        allow(read, 12)
    if not noexec:
        allow("/dev/null", 6)
        allow(".", rights.value if run else rights.value & ~1)
    check(libc.syscall(446, rules, 0))
    os.close(rules)
    if noexec:
        return
    sec = c.CDLL("libseccomp.so.2")
    sec.seccomp_init.restype = c.c_void_p
    ctx = c.c_void_p(sec.seccomp_init(0x7FFF0000))
    if not ctx:
        raise OSError("Cannot initialize seccomp")
    denied = [
        "ptrace",
        "process_vm_readv",
        "process_vm_writev",
        "io_uring_setup",
        "pidfd_getfd",
        "kill",
        "setsid",
        "setpgid",
    ]
    if not network:
        denied += ["socket", "socketpair"]
    for name in denied:
        number = check(sec.seccomp_syscall_resolve_name(name.encode()))
        check(sec.seccomp_rule_add(ctx, 0x50001, number, 0))
    check(sec.seccomp_load(ctx))


if __name__ == "__main__":
    try:
        guard(sys.argv[1] == "1", sys.argv[2] == "1", sys.argv[1] == "noexec", sys.argv[3])
        os.execvp(sys.argv[4], sys.argv[4:])
    except OSError as exc:
        sys.exit(f"Container sandbox unavailable: {exc}")
