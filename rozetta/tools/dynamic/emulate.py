"""Emulate a function with Unicorn. The code never runs on the real processor."""

from __future__ import annotations

from pathlib import Path

PAGE = 0x1000
MAX_MAPPED = 256 * 1024 * 1024
STACK = 0x7F0000000000
STACK_32 = 0xBFF00000
STACK_SIZE = 0x40000
RAW_BASE = 0x400000


def run(
    binary_path: str,
    address: str,
    arch: str | None = None,
    max_instructions: int = 1000,
    registers: dict | None = None,
    **kwargs,
) -> str:
    path = Path(binary_path)
    if not path.exists():
        return f"[ERROR] File not found: {binary_path}"
    try:
        import capstone
        import unicorn
    except ImportError:
        return "[ERROR] Unicorn is not installed. Install rozetta[emulation]."
    try:
        start = int(str(address), 0)
    except ValueError:
        return f"[ERROR] Invalid address: {address}"
    limit = max(1, min(int(max_instructions), 100_000))

    detected, regions = _load(path)
    name = arch or detected
    if name not in _machines():
        return f"[ERROR] Unsupported architecture: {name}. Use x86, x86_64, arm or arm64."
    uc_arch, uc_mode, cs_arch, cs_mode, regs = _machines()[name]
    if not any(base <= start < base + len(data) for base, data in regions):
        spans = ", ".join(f"0x{base:x} to 0x{base + len(data):x}" for base, data in regions[:8])
        return f"[ERROR] 0x{start:x} is not in the file. Mapped ranges: {spans or 'none'}"

    emu = unicorn.Uc(uc_arch, uc_mode)
    decoder = capstone.Cs(cs_arch, cs_mode)
    wide = name in {"x86_64", "arm64"}
    stack = STACK if wide else STACK_32
    sentinel = stack + STACK_SIZE - PAGE  # Returning here ends the run.
    try:
        _map(emu, regions)
        emu.mem_map(stack, STACK_SIZE)
        top = stack + STACK_SIZE - 0x4000
        if name.startswith("x86"):
            emu.mem_write(top, sentinel.to_bytes(8 if wide else 4, "little"))
        else:
            emu.reg_write(regs["lr"], sentinel)
        emu.reg_write(regs["sp"], top)
        for reg, value in (registers or {}).items():
            if str(reg).lower() not in regs:
                return f"[ERROR] Unknown register for {name}: {reg}"
            emu.reg_write(regs[str(reg).lower()], int(str(value), 0))
    except (unicorn.UcError, ValueError) as exc:
        return f"[ERROR] Emulation setup failed: {exc}"

    trace, count = [], 0

    def step(engine, where, size, _data):
        nonlocal count
        count += 1
        if len(trace) < 200:
            code = bytes(engine.mem_read(where, size))
            text = next(
                (f"{i.mnemonic} {i.op_str}".strip() for i in decoder.disasm(code, where)),
                code.hex(),
            )
            trace.append(f"  0x{where:x}: {text}")

    emu.hook_add(unicorn.UC_HOOK_CODE, step)
    begin = start | 1 if name == "arm" and start & 1 else start
    try:
        emu.emu_start(begin, sentinel, timeout=5_000_000, count=limit)
        ended = emu.reg_read(regs["pc"]) == sentinel
        reason = "function returned" if ended else "instruction or time limit reached"
    except unicorn.UcError as exc:
        reason = f"stopped at 0x{emu.reg_read(regs['pc']):x}: {exc}"

    lines = [
        f"[Unicorn emulation @ 0x{start:x}]",
        f"Architecture: {name}",
        f"Instructions executed: {count}",
        f"Stop reason: {reason}",
        f"Return register: 0x{emu.reg_read(regs['ret']):x}",
        "",
        "Trace:",
        *trace,
    ]
    if count > len(trace):
        lines.append(f"  ... {count - len(trace)} more instructions")
    return "\n".join(lines)


def _load(path):
    """Return the architecture and the file's memory layout as (address, bytes) pairs."""
    import lief

    binary = lief.parse(str(path))
    if binary is None:
        return "x86_64", [(RAW_BASE, path.read_bytes())]
    arch = {
        "X86": "x86",
        "X86_64": "x86_64",
        "ARM": "arm",
        "ARM64": "arm64",
    }.get(binary.abstract.header.architecture.name, "unknown")
    if isinstance(binary, lief.PE.Binary):
        base = binary.optional_header.imagebase
        parts = [(base + s.virtual_address, s.content, s.virtual_size) for s in binary.sections]
    elif isinstance(binary, lief.ELF.Binary):
        loads = [s for s in binary.segments if s.type == lief.ELF.Segment.TYPE.LOAD]
        parts = [(s.virtual_address, s.content, s.virtual_size) for s in loads]
    else:
        parts = [
            (s.virtual_address, s.content, s.virtual_size)
            for s in binary.segments
            if s.name != "__PAGEZERO"
        ]
    regions, total = [], 0
    for base, content, size in parts:
        size = max(size, len(content))
        total += size
        if total > MAX_MAPPED:
            break
        if size:
            regions.append((base, bytes(content).ljust(size, b"\0")))
    return arch, regions


def _map(emu, regions):
    pages = set()
    for base, data in regions:
        pages.update(range(base & -PAGE, base + len(data), PAGE))
    run_start = previous = None
    for page in [*sorted(pages), None]:
        if previous is not None and page != previous + PAGE:
            emu.mem_map(run_start, previous + PAGE - run_start)
            run_start = page
        elif run_start is None:
            run_start = page
        previous = page
    for base, data in regions:
        emu.mem_write(base, data)


def _machines():
    import capstone as cs
    import unicorn as uc
    from unicorn import arm64_const, arm_const, x86_const

    def named(module, prefix, names, **extra):
        table = {n: getattr(module, prefix + n.upper()) for n in names.split()}
        return table | {alias: table[n] for alias, n in extra.items()}

    x64 = named(
        x86_const,
        "UC_X86_REG_",
        "rax rbx rcx rdx rsi rdi rbp rsp rip r8 r9 r10 r11 r12 r13 r14 r15",
        sp="rsp",
        pc="rip",
        ret="rax",
    )
    x32 = named(
        x86_const,
        "UC_X86_REG_",
        "eax ebx ecx edx esi edi ebp esp eip",
        sp="esp",
        pc="eip",
        ret="eax",
    )
    a64 = named(
        arm64_const,
        "UC_ARM64_REG_",
        " ".join(f"x{i}" for i in range(31)) + " sp pc",
        lr="x30",
        ret="x0",
    )
    a32 = named(
        arm_const,
        "UC_ARM_REG_",
        " ".join(f"r{i}" for i in range(13)) + " sp lr pc",
        ret="r0",
    )
    return {
        "x86_64": (uc.UC_ARCH_X86, uc.UC_MODE_64, cs.CS_ARCH_X86, cs.CS_MODE_64, x64),
        "x86": (uc.UC_ARCH_X86, uc.UC_MODE_32, cs.CS_ARCH_X86, cs.CS_MODE_32, x32),
        "arm64": (uc.UC_ARCH_ARM64, uc.UC_MODE_ARM, cs.CS_ARCH_ARM64, cs.CS_MODE_ARM, a64),
        "arm": (uc.UC_ARCH_ARM, uc.UC_MODE_ARM, cs.CS_ARCH_ARM, cs.CS_MODE_ARM, a32),
    }
