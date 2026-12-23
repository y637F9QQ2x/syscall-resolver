"""Detection of Windows system-call stubs in raw machine code.

Pure Python, standard library only.  The detector works on an immutable copy
of the input and every access is bounds-checked.  For any input it either
returns a list of :class:`SyscallStub` or raises :class:`~.errors.ParseError`
when a hard cap is exceeded: input larger than :data:`MAX_SCAN_BYTES`, more
than :data:`MAX_STUBS` results, or more than :data:`MAX_CANDIDATES` /
:data:`MAX_RESOLVER_CANDIDATES` candidate positions (which bounds the work
spent on pathological input).  An unsupported ``arch`` argument raises
:class:`ValueError`.

Recognised shapes (the ``kind`` of a :class:`SyscallStub`):

x64
  ``direct``
      ``mov r10, rcx; mov eax, SSN; syscall`` -- optionally with the
      ``test byte ptr [7FFE0308h], 1; jne $+5`` check used by current ntdll,
      ``int 2Eh`` as the transfer, ``mov eax, SSN`` placed before
      ``mov r10, rcx``, the alternative ``49 89 CA`` encoding of
      ``mov r10, rcx``, ``mov rax, SSN`` (``48 C7 C0``) as the SSN load and
      up to four NOP-style padding instructions.  Before ``syscall`` /
      ``int 2Eh`` (never before a jump) up to three argument moves between
      registers or ``[rsp+disp]`` that write neither EAX/RAX, RSP nor R10 are
      accepted (score at most 0.85).
  ``indirect``
      the same SSN load followed by a jump instead of ``syscall``:
      ``jmp rel32``, ``jmp rel8``, ``jmp qword ptr [rip+disp32]``,
      ``jmp qword ptr [reg(+disp)]``, ``jmp reg`` or
      ``mov reg, imm64; jmp reg``.  When the jump target can be computed from
      the scanned bytes it is checked for a ``syscall; ret`` gadget.
  ``hooked``
      a slot inside an array of ntdll-style stubs whose first bytes were
      replaced by a jump (inline hook) while the original ``syscall`` is still
      present.  The SSN is inferred from clean neighbouring stubs, which is the
      idea behind Halo's Gate / Tartarus' Gate.
  ``dynamic``
      ``mov r10, rcx`` followed by ``syscall`` (or by a jump after a
      non-immediate ``mov eax, ...``) where the SSN is produced at run time,
      as in Hell's Gate's ``HellDescent`` or SysWhispers2.  A bare
      ``mov r10, rcx; jmp reg`` counts only right after the four argument
      registers are restored from the home space (``mov rcx, [rsp+8]`` ...
      ``mov r9, [rsp+20h]``, the SysWhispers3 "jumper" shape); the stub then
      starts at that restore.  ``ssn`` is :data:`SSN_UNKNOWN`.
  ``hells_gate``
      code that looks for the ``4C 8B D1 B8`` stub signature (as the imm32 of
      a ``cmp``/``mov``/``push``, or as four byte compares within 64 bytes)
      and, nearby, reads a stub's SSN bytes (``[reg+4]``/``[reg+5]`` loads or
      ``cmp byte [reg+6/7], 0``).  Hook checks (``cmp byte [..], 0E9h``) or
      0x20-stride arithmetic raise the score (neighbour walking as in Halo's
      Gate).  Also sorted-Zw resolvers (SysWhispers2/3, FreshyCalls): a
      compare of an export name with the word ``'Zw'`` with an export-directory
      read (``[reg+3Ch]`` or ``[reg+88h]``) in the same window.  ``ssn`` is
      :data:`SSN_UNKNOWN`.

x86
  ``sysenter``
      ``mov eax, SSN; [mov edx, esp]; sysenter``, the same reached through a
      ``call`` to a ``sysenter`` helper, and ``mov edx, 7FFE0300h; call [edx]``
      (or ``call edx``, the XP RTM/SP1 form).
  ``int2e``
      ``mov eax, SSN; [lea edx, [esp+4]]; int 2Eh``.
  ``wow64``
      ``mov eax, imm32; mov edx, imm32; call edx`` or
      ``call dword ptr fs:[0C0h]``.  The low 16 bits of the immediate are the
      SSN (WoW64 ntdll keeps other data in the upper half).

For ``direct``/``indirect``/``sysenter``/``int2e`` the immediate must have its
upper 16 bits clear (``B8 xx xx 00 00``).
"""

from __future__ import annotations

import heapq
import re
from bisect import bisect_left
from collections import Counter, deque
from dataclasses import dataclass
from types import MappingProxyType
from typing import Deque, Dict, Iterable, Iterator, List, Optional, Set, Tuple

from .errors import ParseError
from .reader import BytesLike, as_bytes

__all__ = [
    "ARCHES",
    "KIND_DIRECT",
    "KIND_DYNAMIC",
    "KIND_HELLS_GATE",
    "KIND_HOOKED",
    "KIND_INDIRECT",
    "KIND_INT2E",
    "KIND_SYSENTER",
    "KIND_WOW64",
    "CONTEXT_SPAN",
    "MAX_CANDIDATES",
    "MAX_RESOLVER_CANDIDATES",
    "MAX_SCAN_BYTES",
    "MAX_STUBS",
    "MAX_STUB_SPAN",
    "MAX_TRANSFER_SITES",
    "SEARCH_WINDOW",
    "SSN_UNKNOWN",
    "STUB_KINDS",
    "SyscallStub",
    "detect_stubs",
    "find_transfer_sites",
    "match_stub_at",
    "merge_windows",
    "normalize_arch",
]

SSN_UNKNOWN = -1
MAX_SSN = 0xFFFF
MAX_SCAN_BYTES = 64 * 1024 * 1024
MAX_STUBS = 250_000
#: Positions tried as the start of a stub (``mov r10, rcx`` / ``mov eax`` opcodes) per call.
MAX_CANDIDATES = 4_000_000
#: Signature constants / compare clusters examined by the resolver heuristic per call.
MAX_RESOLVER_CANDIDATES = 100_000
#: Upper bound on ``len(instruction_bytes)`` of any reported stub.
MAX_STUB_SPAN = 64
#: Default cap of :func:`find_transfer_sites` per call.
MAX_TRANSFER_SITES = 10_000
#: Upper bound on how far (in bytes) any heuristic looks away from a match:
#: the neighbour walk covers at most 512 slots of at most 64 bytes.
CONTEXT_SPAN = 64 * 1024
#: Start positions covered by one regular-expression search.  A search holds the GIL until it
#: returns, so long buffers are searched in windows of this size (see :func:`_windowed_finditer`).
SEARCH_WINDOW = 1 << 20

KIND_DIRECT = "direct"
KIND_INDIRECT = "indirect"
KIND_HOOKED = "hooked"
KIND_DYNAMIC = "dynamic"
KIND_HELLS_GATE = "hells_gate"
KIND_SYSENTER = "sysenter"
KIND_INT2E = "int2e"
KIND_WOW64 = "wow64"

X64_KINDS = (KIND_DIRECT, KIND_INDIRECT, KIND_HOOKED, KIND_DYNAMIC, KIND_HELLS_GATE)
X86_KINDS = (KIND_SYSENTER, KIND_INT2E, KIND_WOW64)
STUB_KINDS = X64_KINDS + X86_KINDS

ARCHES = ("x64", "x86")
_ARCH_ALIASES = MappingProxyType({
    "x64": "x64",
    "x86_64": "x64",
    "x86-64": "x64",
    "amd64": "x64",
    "x86": "x86",
    "i386": "x86",
    "i686": "x86",
    "ia32": "x86",
})


def normalize_arch(arch: str) -> str:
    """Map an architecture name (``"x64"``, ``"x86_64"``, ``"i386"`` ...) to ``"x64"`` or ``"x86"``."""
    if isinstance(arch, str):
        key = arch.strip().lower()
        if key in _ARCH_ALIASES:
            return _ARCH_ALIASES[key]
    raise ValueError(f"unsupported architecture: {arch!r} (expected one of {', '.join(ARCHES)})")


@dataclass(frozen=True)
class SyscallStub:
    """One detected stub.

    ``offset`` is relative to the scanned buffer, ``instruction_bytes`` are the
    matched bytes (``data[offset:offset + len(instruction_bytes)]``), ``ssn`` is
    :data:`SSN_UNKNOWN` when the number is only known at run time, ``score``
    is the pattern-specificity part of the confidence and ``detail`` says what
    was matched.
    """

    offset: int
    ssn: int
    kind: str
    instruction_bytes: bytes
    score: float = 1.0
    detail: str = ""

    @property
    def end(self) -> int:
        return self.offset + len(self.instruction_bytes)

    @property
    def ssn_known(self) -> bool:
        return self.ssn >= 0


# --------------------------------------------------------------------------- helpers

_PROLOGUE_MASM = b"\x4c\x8b\xd1"  # mov r10, rcx (MSVC/MASM encoding)
_PROLOGUE_NASM = b"\x49\x89\xca"  # mov r10, rcx (alternative encoding)
_PROLOGUE_RE = re.compile(b"\x4c\x8b\xd1|\x49\x89\xca")

_KUSD_TEST = b"\xf6\x04\x25\x08\x03\xfe\x7f\x01"  # test byte ptr [7FFE0308h], 1
_JNE_SHORT_3 = b"\x75\x03"  # jne $+5 (to the int 2Eh path)
_NOPS = (
    b"\x66\x0f\x1f\x84\x00\x00\x00\x00\x00",
    b"\x0f\x1f\x84\x00\x00\x00\x00\x00",
    b"\x0f\x1f\x80\x00\x00\x00\x00",
    b"\x66\x0f\x1f\x44\x00\x00",
    b"\x0f\x1f\x44\x00\x00",
    b"\x0f\x1f\x40\x00",
    b"\x0f\x1f\x00",
    b"\x66\x90",
    b"\x90",
)
_MAX_FILLERS = 4

_SYSCALL = b"\x0f\x05"
_INT2E = b"\xcd\x2e"
_SYSENTER = b"\x0f\x34"
_GADGET = b"\x0f\x05\xc3"  # syscall; ret

_REG64 = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
          "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")

_X86_FILLERS = (
    b"\x8d\x54\x24\x04",  # lea edx, [esp+4]
    b"\x8b\xd4",  # mov edx, esp
    b"\x89\xe2",  # mov edx, esp
    b"\x33\xc9",  # xor ecx, ecx
    b"\x31\xc9",  # xor ecx, ecx
) + _NOPS
_WOW64_FS_C0 = b"\x64\xff\x15\xc0\x00\x00\x00"  # call dword ptr fs:[0C0h]
_KUSD_SYSTEMCALL = 0x7FFE0300


def _s32(data: bytes, i: int) -> int:
    return int.from_bytes(data[i:i + 4], "little", signed=True)


def _u32(data: bytes, i: int) -> int:
    return int.from_bytes(data[i:i + 4], "little")


def _u64(data: bytes, i: int) -> int:
    return int.from_bytes(data[i:i + 8], "little")


def _windowed_finditer(pattern: re.Pattern[bytes], data: bytes, lo: int, hi: int,
                       reach: int) -> Iterator[re.Match[bytes]]:
    """The matches of ``pattern.finditer(data, lo, hi)``, found by searches of at most one window each.

    ``reach`` is the longest possible match (no match is empty).  Each search covers
    :data:`SEARCH_WINDOW` start positions plus ``reach - 1`` bytes so that a match starting in
    the window is seen whole; the next window starts where the last reported match ended (or
    at the window end), which is exactly where a single search over ``[lo, hi)`` would resume.
    """
    pos = lo
    while pos < hi:
        window_end = min(hi, pos + SEARCH_WINDOW)
        stop = min(hi, window_end + reach - 1)
        last = window_end
        for m in pattern.finditer(data, pos, stop):
            if m.start() >= window_end:
                break
            yield m
            last = max(last, m.end())
        pos = last


def _match_any(data: bytes, i: int, patterns: Iterable[bytes]) -> int:
    for pat in patterns:
        if data.startswith(pat, i):
            return len(pat)
    return 0


def _modrm(data: bytes, j: int) -> Optional[Tuple[int, int, int, int, Optional[int]]]:
    """Decode a ModRM byte (+SIB, +displacement) at ``data[j]``.

    Returns ``(length, mod, reg, rm, displacement)`` or ``None`` when truncated.
    """
    n = len(data)
    if j < 0 or j >= n:
        return None
    m = data[j]
    mod, reg, rm = m >> 6, (m >> 3) & 7, m & 7
    k = j + 1
    disp: Optional[int] = None
    if mod != 3 and rm == 4:
        if k >= n:
            return None
        sib = data[k]
        k += 1
        if mod == 0 and (sib & 7) == 5:
            if k + 4 > n:
                return None
            disp = _s32(data, k)
            k += 4
    elif mod == 0 and rm == 5:
        if k + 4 > n:
            return None
        disp = _s32(data, k)
        k += 4
    if mod == 1:
        if k + 1 > n:
            return None
        disp = int.from_bytes(data[k:k + 1], "little", signed=True)
        k += 1
    elif mod == 2:
        if k + 4 > n:
            return None
        disp = _s32(data, k)
        k += 4
    return k - j, mod, reg, rm, disp


def _classify_target(data: bytes, target: int, how: str) -> Tuple[float, str]:
    if 0 <= target and data.startswith(_GADGET, target):
        return 0.9, f"{how} to a syscall;ret gadget at offset {target:#x}"
    if 0 <= target < len(data):
        return 0.6, f"{how} to offset {target:#x}, which is not a syscall;ret gadget"
    return 0.8, f"{how} to a target outside the scanned bytes"


# --------------------------------------------------------------------------- x64


def _skip_x64_fillers(data: bytes, i: int) -> Tuple[int, bool]:
    """Skip up to four filler instructions; report whether all were the ntdll ones."""
    canonical = True
    for _ in range(_MAX_FILLERS):
        step = _match_any(data, i, (_KUSD_TEST, _JNE_SHORT_3))
        if not step:
            step = _match_any(data, i, _NOPS)
            if not step:
                break
            canonical = False
        i += step
    return i, canonical


def _jmp_memory(data: bytes, i: int) -> Optional[Tuple[int, str]]:
    """``jmp qword ptr [reg(+disp)]`` (``FF /4`` with a memory operand, optionally ``41`` REX.B) at ``data[i]``.

    Returns ``(length, description)``.  ``jmp qword ptr [rip+disp32]`` is decoded by the caller.
    """
    n = len(data)
    rex_b = i < n and data[i] == 0x41
    j = i + 1 if rex_b else i
    if j >= n or data[j] != 0xFF:
        return None
    decoded = _modrm(data, j + 1)
    if decoded is None:
        return None
    length, mod, reg, rm, disp = decoded
    if reg != 4 or mod == 3 or (mod == 0 and rm == 5):
        return None
    if rm == 4:
        operand = "memory operand"
    else:
        operand = _REG64[rm + (8 if rex_b else 0)]
        if disp:
            operand += f"{disp:+#x}"
    return j + 1 + length - i, f"jmp qword ptr [{operand}]"


def _x64_transfer(data: bytes, i: int, base: int) -> Optional[Tuple[str, int, float, str]]:
    """Decode the control transfer at ``data[i]`` -> ``(kind, length, score, detail)``."""
    n = len(data)
    if data.startswith(_SYSCALL, i):
        return KIND_DIRECT, 2, 0.95, "syscall"
    if data.startswith(_INT2E, i):
        return KIND_DIRECT, 2, 0.9, "int 2Eh"
    if i < 0 or i >= n:
        return None
    b0 = data[i]
    if b0 == 0xE9 and i + 5 <= n:
        target = i + 5 + _s32(data, i + 1)
        score, detail = _classify_target(data, target, "jmp rel32")
        return KIND_INDIRECT, 5, score, detail
    if b0 == 0xEB and i + 2 <= n:
        # A short jump is ordinary branch code (e.g. to a function epilogue) unless it lands on a
        # "syscall; ret" gadget, so only that case counts (the System32 survey found the others).
        target = i + 2 + int.from_bytes(data[i + 1:i + 2], "little", signed=True)
        if 0 <= target and data.startswith(_GADGET, target):
            score, detail = _classify_target(data, target, "jmp rel8")
            return KIND_INDIRECT, 2, score, detail
        return None
    if b0 == 0xFF and i + 2 <= n:
        b1 = data[i + 1]
        if b1 == 0x25 and i + 6 <= n:
            slot = i + 6 + _s32(data, i + 2)
            if 0 <= slot <= n - 8:
                pointer = _u64(data, slot)
                if pointer == 0:
                    score, detail = 0.8, "jmp qword ptr [rip+disp32]; the pointer is zero in the scanned bytes (set at run time)"
                else:
                    score, detail = _classify_target(data, pointer - base, "jmp qword ptr [rip+disp32]")
            else:
                score, detail = 0.8, "jmp qword ptr [rip+disp32]; the pointer is outside the scanned bytes"
            return KIND_INDIRECT, 6, score, detail
        if 0xE0 <= b1 <= 0xE7:
            return KIND_INDIRECT, 2, 0.8, f"jmp {_REG64[b1 - 0xE0]}"
    if b0 == 0x41 and i + 3 <= n and data[i + 1] == 0xFF and 0xE0 <= data[i + 2] <= 0xE7:
        return KIND_INDIRECT, 3, 0.8, f"jmp {_REG64[8 + data[i + 2] - 0xE0]}"
    if b0 in (0x48, 0x49) and i + 10 <= n and 0xB8 <= data[i + 1] <= 0xBF:
        reg = data[i + 1] - 0xB8 + (8 if b0 == 0x49 else 0)
        jump = bytes((0xFF, 0xE0 + reg)) if reg < 8 else bytes((0x41, 0xFF, 0xE0 + reg - 8))
        if data.startswith(jump, i + 10):
            name = _REG64[reg]
            score, detail = _classify_target(data, _u64(data, i + 2) - base, f"mov {name}, imm64; jmp {name}")
            return KIND_INDIRECT, 10 + len(jump), score, detail
    memory = _jmp_memory(data, i)
    if memory is not None:
        return KIND_INDIRECT, memory[0], 0.8, memory[1]
    return None


def _is_prologue(data: bytes, i: int) -> bool:
    return data.startswith(_PROLOGUE_MASM, i) or data.startswith(_PROLOGUE_NASM, i)


def _is_mov_eax_imm16(data: bytes, i: int) -> bool:
    """``B8 xx xx 00 00`` at ``data[i]``."""
    return 0 <= i and i + 5 <= len(data) and data[i] == 0xB8 and data[i + 3] == 0 and data[i + 4] == 0


_MOV_RAX_IMM32 = b"\x48\xc7\xc0"  # mov rax, imm32 (sign-extended), as MASM encodes "mov rax, 18h"


def _ssn_load(data: bytes, i: int) -> Tuple[int, int]:
    """``(length, SSN)`` of ``mov eax, imm32`` (``B8``) or ``mov rax, imm32`` (``48 C7 C0``) at ``data[i]``
    whose immediate has its upper 16 bits clear; ``(0, SSN_UNKNOWN)`` otherwise."""
    if _is_mov_eax_imm16(data, i):
        return 5, data[i + 1] | (data[i + 2] << 8)
    if 0 <= i and i + 7 <= len(data) and data.startswith(_MOV_RAX_IMM32, i) and data[i + 5] == 0 and data[i + 6] == 0:
        return 7, data[i + 3] | (data[i + 4] << 8)
    return 0, SSN_UNKNOWN


#: Argument moves accepted between the SSN load and ``syscall`` / ``int 2Eh`` (inline-assembly stubs).
_MAX_ARGUMENT_MOVES = 3
#: Registers an argument move must not write: RAX/EAX (the SSN), RSP and R10 (the first argument).
_PROTECTED_REGISTERS = frozenset((0, 4, 10))


def _argument_move(data: bytes, i: int) -> int:
    """Length of a ``mov`` at ``data[i]`` between registers or between a register and ``[rsp(+disp)]`` that
    writes neither EAX/RAX, RSP nor R10; 0 if there is none."""
    n = len(data)
    if i < 0 or i >= n:
        return 0
    j = i
    rex = 0
    if 0x40 <= data[j] <= 0x4F:
        rex = data[j]
        j += 1
    if j >= n or data[j] not in (0x89, 0x8B):
        return 0
    opcode = data[j]
    decoded = _modrm(data, j + 1)
    if decoded is None:
        return 0
    length, mod, reg, rm, _disp = decoded
    reg_full = reg + (8 if rex & 4 else 0)
    if mod == 3:
        destination: Optional[int] = rm + (8 if rex & 1 else 0) if opcode == 0x89 else reg_full
    else:
        if rm != 4 or rex & 3:
            return 0
        sib = data[j + 2]  # present: _modrm decoded it for rm == 4
        if (sib & 7) != 4 or ((sib >> 3) & 7) != 4:
            return 0  # only [rsp] / [rsp+disp], without an index
        destination = None if opcode == 0x89 else reg_full
    if destination in _PROTECTED_REGISTERS:
        return 0
    return j + 1 + length - i


def _match_x64_immediate(data: bytes, p: int, base: int) -> Optional[SyscallStub]:
    """Match an immediate-SSN stub around the ``mov r10, rcx`` at ``p``."""
    forms = []
    after, ssn_after = _ssn_load(data, p + 3)
    if after:
        forms.append((p, ssn_after, p + 3 + after, after == 5 and data.startswith(_PROLOGUE_MASM, p)))
    for size in (5, 7):
        before, ssn_before = _ssn_load(data, p - size)
        if before == size:
            forms.append((p - size, ssn_before, p + 3, False))
    for start, ssn, i, canonical in forms:
        i, fillers_canonical = _skip_x64_fillers(data, i)
        transfer = _x64_transfer(data, i, base)
        moves = 0
        if transfer is None:
            j = i
            while moves < _MAX_ARGUMENT_MOVES:
                step = _argument_move(data, j)
                if not step:
                    break
                j += step
                moves += 1
            if moves and (data.startswith(_SYSCALL, j) or data.startswith(_INT2E, j)):
                i, transfer = j, _x64_transfer(data, j, base)
        if transfer is None:
            continue
        kind, length, score, detail = transfer
        if kind == KIND_DIRECT and not (canonical and fillers_canonical):
            score = min(score, 0.9)
        if moves:
            score = min(score, 0.85)
            detail += f" after {moves} argument move(s)"
        return SyscallStub(start, ssn, kind, data[start:i + length], score, detail)
    return None


def _decode_dynamic_load(data: bytes, i: int) -> int:
    """Length of a non-immediate ``mov eax, r/m32`` / ``movzx eax, r/m16`` at ``data[i]`` (0 if none)."""
    n = len(data)
    j = i
    if j < 0 or j >= n:
        return 0
    rex = data[j] if 0x40 <= data[j] <= 0x43 else None  # REX without W/R: destination stays EAX
    if rex is not None:
        j += 1
    if j < n and data[j] == 0x8B:
        j += 1
    elif j + 1 < n and data[j] == 0x0F and data[j + 1] == 0xB7:
        j += 2
    else:
        return 0
    decoded = _modrm(data, j)
    if decoded is None:
        return 0
    length, mod, reg, rm, _disp = decoded
    if reg != 0:
        return 0
    if mod == 3 and rm == 0 and rex is None and data[j - 1] == 0x8B:
        return 0  # mov eax, eax
    return j - i + length


#: ``mov rcx, [rsp+8]; mov rdx, [rsp+10h]; mov r8, [rsp+18h]; mov r9, [rsp+20h]``: the argument registers
#: restored from the home space after a call that produced the SSN (the SysWhispers3 "jumper" shape).
_HOME_SPACE_RESTORE = bytes.fromhex("488b4c2408488b5424104c8b4424184c8b4c2420")


def _match_x64_dynamic(data: bytes, p: int, base: int) -> Optional[SyscallStub]:
    """Match a run-time-SSN stub around the ``mov r10, rcx`` at ``p``."""
    start = p
    i = p + 3
    load = _decode_dynamic_load(data, i)
    if load:
        i += load
    else:
        for k in range(2, 11):
            if p - k >= 0 and _decode_dynamic_load(data, p - k) == k:
                start, load = p - k, k
                break
    i, _ = _skip_x64_fillers(data, i)
    transfer = _x64_transfer(data, i, base)
    if transfer is None:
        return None
    kind, length, _score, detail = transfer
    how = "EAX loaded from a non-immediate operand" if load else "EAX set before the stub"
    if kind == KIND_DIRECT:
        score = 0.7 if load else 0.6
    elif load:
        score = 0.6
    elif p >= len(_HOME_SPACE_RESTORE) and data.startswith(_HOME_SPACE_RESTORE, p - len(_HOME_SPACE_RESTORE)):
        start, score = p - len(_HOME_SPACE_RESTORE), 0.6
        how = "EAX set by a call before the argument registers are restored from the home space"
    else:
        return None  # bare "mov r10, rcx; jmp ..." is not specific enough
    return SyscallStub(start, SSN_UNKNOWN, KIND_DYNAMIC, data[start:i + length], score,
                       f"SSN chosen at run time ({how}); {detail}")


def _check_candidates(count: int) -> None:
    if count > MAX_CANDIDATES:
        raise ParseError(f"more than {MAX_CANDIDATES} candidate stub positions; refusing to continue")


def _scan_x64(data: bytes, base: int) -> List[SyscallStub]:
    stubs: List[SyscallStub] = []
    last_end = 0
    for count, m in enumerate(_windowed_finditer(_PROLOGUE_RE, data, 0, len(data), 3), 1):
        _check_candidates(count)
        p = m.start()
        if p < last_end:
            continue
        stub = _match_x64_immediate(data, p, base) or _match_x64_dynamic(data, p, base)
        if stub is None or stub.offset < last_end:
            continue
        stubs.append(stub)
        last_end = stub.end
        if len(stubs) > MAX_STUBS:
            raise ParseError(f"more than {MAX_STUBS} syscall stubs; refusing to continue")
    return stubs


# ----------------------------------------------------------------- hooked x64 stubs

_MAX_WALK = 512


def _dominant_stride(clean: List[SyscallStub]) -> Optional[int]:
    counts: Counter = Counter()
    for a, b in zip(clean, clean[1:]):
        if b.ssn == a.ssn + 1:
            delta = b.offset - a.offset
            if 8 <= delta <= 64:
                counts[delta] += 1
    if not counts:
        return None
    stride, count = max(counts.items(), key=lambda kv: (kv[1], -kv[0]))
    return stride if count >= 2 else None


def _hook_at(data: bytes, p: int) -> Optional[Tuple[int, str]]:
    """Recognise an inline-hook jump at the start of a stub slot -> ``(length, description)``."""
    n = len(data)
    if p < 0 or p >= n:
        return None
    b0 = data[p]
    if b0 == 0xE9 and p + 5 <= n:
        return 5, "jmp rel32 at +0"
    if b0 == 0xFF and p + 6 <= n and data[p + 1] == 0x25:
        return 6, "jmp qword ptr [rip+disp32] at +0"
    if p + 12 <= n and data.startswith(b"\x48\xb8", p) and data.startswith(b"\xff\xe0", p + 10):
        return 12, "mov rax, imm64; jmp rax at +0"
    if p + 13 <= n and data.startswith(b"\x49\xbb", p) and data.startswith(b"\x41\xff\xe3", p + 10):
        return 13, "mov r11, imm64; jmp r11 at +0"
    if b0 == 0x68 and p + 6 <= n and data[p + 5] == 0xC3:
        return 6, "push imm32; ret at +0"
    if _is_prologue(data, p):
        if p + 8 <= n and data[p + 3] == 0xE9:
            return 8, "jmp rel32 at +3"
        if _is_mov_eax_imm16(data, p + 3):
            if p + 13 <= n and data[p + 8] == 0xE9:
                return 13, "jmp rel32 at +8"
            if p + 14 <= n and data[p + 8] == 0xFF and data[p + 9] == 0x25:
                return 14, "jmp qword ptr [rip+disp32] at +8"
    return None


def _recover_hooked(data: bytes, stubs: List[SyscallStub]) -> List[SyscallStub]:
    clean = sorted((s for s in stubs if s.kind == KIND_DIRECT and s.ssn_known), key=lambda s: s.offset)
    if len(clean) < 3:
        return stubs
    stride = _dominant_stride(clean)
    if stride is None:
        return stubs
    clean_at = {s.offset: s for s in clean}
    found: Dict[int, List] = {}  # offset -> [ssn, hook length, description, {directions}]
    rejected: Set[int] = set()
    for anchor in clean:
        for direction in (1, -1):
            walk = []
            for k in range(1, _MAX_WALK + 1):
                p = anchor.offset + direction * k * stride
                ssn = anchor.ssn + direction * k
                if p < 0 or p + stride > len(data) or not 0 <= ssn <= MAX_SSN:
                    break
                neighbour = clean_at.get(p)
                if neighbour is not None:
                    if neighbour.ssn != ssn:
                        walk = []  # numbering does not continue: do not trust this run
                    break
                hook = _hook_at(data, p)
                if hook is None or data.find(_SYSCALL, p + hook[0], p + stride) < 0:
                    break
                walk.append((p, ssn, hook[0], hook[1]))
            for p, ssn, length, description in walk:
                record = found.get(p)
                if record is None:
                    if len(found) >= MAX_STUBS:
                        raise ParseError(f"more than {MAX_STUBS} syscall stubs; refusing to continue")
                    found[p] = [ssn, length, description, {direction}]
                elif record[0] != ssn:
                    rejected.add(p)
                else:
                    record[3].add(direction)
    if not found:
        return stubs
    # Index by offset (scan results never share one); list.index() here would make recovery quadratic.
    position = {s.offset: k for k, s in enumerate(stubs)}
    result = list(stubs)
    for p in sorted(found):
        if p in rejected:
            continue
        ssn, length, description, directions = found[p]
        both = len(directions) == 2
        k = position.get(p)
        if k is not None:
            existing = stubs[k]
            if existing.kind == KIND_INDIRECT and existing.ssn == ssn:
                # The jump sits after "mov eax, SSN": the immediate is intact and agrees with the neighbours.
                result[k] = SyscallStub(
                    p, ssn, KIND_HOOKED, existing.instruction_bytes, 0.85,
                    f"{description}; the intact immediate SSN agrees with neighbouring stubs")
            continue
        sides = "both neighbours agree" if both else "one neighbour"
        result.append(SyscallStub(p, ssn, KIND_HOOKED, data[p:p + length], 0.8 if both else 0.7,
                                  f"{description}; SSN inferred from neighbouring stubs (stride {stride:#x}, {sides})"))
        if len(result) > MAX_STUBS:
            raise ParseError(f"more than {MAX_STUBS} syscall stubs; refusing to continue")
    return result


# ------------------------------------------------------------- Hell's Gate resolvers

_SIGNATURE = b"\x4c\x8b\xd1\xb8"
_SIGNATURE_IMMS = frozenset((0x4C, 0x8B, 0xD1, 0xB8))
_CMP_RM8_IMM8 = re.compile(b"\x80[\x38-\x3f\x78-\x7f\xb8-\xbf\xf8-\xff]")  # 80 /7 ib
_CMP_AL_IMM8 = re.compile(b"\x3c[\x4c\x8b\xd1\xb8\xe9]")  # cmp al, imm8
_HG_CLUSTER = 64
_HG_BEFORE = 64
_HG_AFTER = 160
_EXTRACT_CANDIDATE = re.compile(b"\x0f[\xb6\xb7]|\x8a|\x66[\x40-\x4f]?\x8b|\x80")
_WALK_PATTERNS = (
    re.compile(b"[\x40-\x4f]?\x83[\xc0-\xc7\xe8-\xef]\x20"),  # add/sub reg, 20h
    re.compile(b"[\x40-\x4f]?\xc1[\xe0-\xe7]\x05"),  # shl reg, 5
    re.compile(b"[\x40-\x4f]?\x6b[\xc0-\xff]\x20"),  # imul reg, reg, 20h
)


def _cmp_rm8_hits(data: bytes, lo: int, hi: int) -> Iterator[Tuple[int, int, int]]:
    for m in _windowed_finditer(_CMP_RM8_IMM8, data, lo, hi, 2):
        p = m.start()
        decoded = _modrm(data, p + 1)
        if decoded is not None and p + 1 + decoded[0] < len(data):
            imm_at = p + 1 + decoded[0]
            yield p, imm_at + 1, data[imm_at]


def _cmp_al_hits(data: bytes, lo: int, hi: int) -> Iterator[Tuple[int, int, int]]:
    for m in _windowed_finditer(_CMP_AL_IMM8, data, lo, hi, 2):
        yield m.start(), m.end(), data[m.start() + 1]


def _cmp_imm8_hits(data: bytes, lo: int, hi: int) -> Iterator[Tuple[int, int, int]]:
    """``(position, end, imm8)`` of ``cmp r/m8, imm8`` and ``cmp al, imm8`` starting in ``[lo, hi)``, in order."""
    return heapq.merge(_cmp_rm8_hits(data, lo, hi), _cmp_al_hits(data, lo, hi))


def _signature_compare_clusters(data: bytes) -> Iterator[Tuple[int, int]]:
    """Windows of <= 64 bytes that compare bytes against 4C, 8B, D1 and B8 -> ``(start, end)``.

    Streams over the compares with a sliding window, so memory stays constant; ``counts`` holds
    how often each constant occurs in the window, so every compare costs O(1).
    """
    window: Deque[Tuple[int, int, int]] = deque()
    counts: Counter = Counter()
    for hit in _cmp_imm8_hits(data, 0, len(data)):
        if hit[2] not in _SIGNATURE_IMMS:
            continue
        while window and window[0][0] <= hit[0] - _HG_CLUSTER:
            dropped = window.popleft()[2]
            counts[dropped] -= 1
            if not counts[dropped]:
                del counts[dropped]
        window.append(hit)
        counts[hit[2]] += 1
        if len(counts) == len(_SIGNATURE_IMMS):  # every window entry is one of the four constants
            yield window[0][0], max(end for _p, end, _imm in window)
            window.clear()
            counts.clear()


def _is_ssn_extraction(data: bytes, m: "re.Match[bytes]") -> bool:
    """Whether the :data:`_EXTRACT_CANDIDATE` match ``m`` reads a stub's SSN bytes."""
    p = m.start()
    op = data[p]
    if op == 0x0F:
        wide = data[p + 1] == 0xB7
        decoded = _modrm(data, p + 2)
        wanted = (4,) if wide else (4, 5)
        return bool(decoded and decoded[1] == 1 and decoded[4] in wanted)
    if op == 0x8A:
        decoded = _modrm(data, p + 1)
        return bool(decoded and decoded[1] == 1 and decoded[4] in (4, 5))
    if op == 0x66:
        decoded = _modrm(data, m.end())
        return bool(decoded and decoded[1] == 1 and decoded[4] == 4)
    # 0x80: cmp byte ptr [reg+6/7], 0
    decoded = _modrm(data, p + 1)
    if decoded and decoded[1] == 1 and decoded[2] == 7 and decoded[4] in (6, 7):
        imm_at = p + 1 + decoded[0]
        return imm_at < len(data) and data[imm_at] == 0
    return False


def _ssn_extraction_evidence(data: bytes, lo: int, hi: int) -> bool:
    """Reads of a stub's SSN bytes: ``[reg+4]``/``[reg+5]`` loads or ``cmp byte [reg+6/7], 0``."""
    return any(_is_ssn_extraction(data, m) for m in _EXTRACT_CANDIDATE.finditer(data, lo, hi))


class _ExtractionEvidence:
    """:func:`_ssn_extraction_evidence` for windows whose ``lo`` never decreases, each byte decoded once.

    Re-scanning the overlapping window of every resolver candidate costs O(candidates x window) on
    crafted input; this walks :data:`_EXTRACT_CANDIDATE` matches forward once instead.  The answers are
    the same: no alternative of the pattern can start on a byte that an earlier match consumed (``B6``,
    ``B7``, ``40``-``4F``, ``8B``), so a match found by a scan from any earlier offset is the match a
    scan from ``lo`` finds, and a match a window cuts off at ``hi`` is excluded by its end.
    """

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._matches: Optional[Iterator["re.Match[bytes]"]] = None
        self._next = 0  # every match starting before this offset has been examined
        self._hits: Deque[Tuple[int, int]] = deque()  # (start, end) of examined SSN reads, ascending

    def __call__(self, lo: int, hi: int) -> bool:
        while self._hits and self._hits[0][0] < lo:
            self._hits.popleft()
        if self._next < lo:  # skip the bytes between windows instead of decoding them
            self._matches, self._next = _EXTRACT_CANDIDATE.finditer(self._data, lo), lo
        elif self._matches is None:
            self._matches = _EXTRACT_CANDIDATE.finditer(self._data, self._next)
        while self._next < hi:
            m = next(self._matches, None)
            if m is None:
                self._next = len(self._data) + 1
                break
            self._next = m.start() + 1
            if _is_ssn_extraction(self._data, m):
                self._hits.append((m.start(), m.end()))
        for start, end in self._hits:
            if start >= hi:
                break
            if end <= hi:
                return True
        return False


def _neighbour_walk_evidence(data: bytes, lo: int, hi: int) -> bool:
    """Hook checks (``cmp byte [..], 0E9h``) or 0x20-stride arithmetic used to walk neighbouring stubs."""
    if any(imm == 0xE9 for _p, _end, imm in _cmp_imm8_hits(data, lo, hi)):
        return True
    return any(pattern.search(data, lo, hi) for pattern in _WALK_PATTERNS)


def _imm32_operand_start(data: bytes, p: int) -> Optional[int]:
    """Start of an instruction whose imm32 operand is ``data[p:p+4]``, for the forms resolvers use.

    Accepted: ``cmp eax, imm32`` (3D), ``push imm32`` (68), ``mov r32, imm32``
    (B8+r), ``cmp r/m32, imm32`` (81 /7) and ``mov r/m32, imm32`` (C7 /0).
    The returned offset is that of the opcode byte; a REX prefix in front of
    it is not included because it cannot be told apart from the last byte of
    the previous instruction.
    """
    if p >= 1 and (data[p - 1] in (0x3D, 0x68) or 0xB8 <= data[p - 1] <= 0xBF):
        return p - 1
    for k in range(1, 8):
        s = p - 1 - k
        if s < 0:
            break
        if data[s] in (0x81, 0xC7):
            decoded = _modrm(data, s + 1)
            if decoded is not None and decoded[0] == k and decoded[2] == (7 if data[s] == 0x81 else 0):
                return s
    return None


_ZW_WORD = re.compile(b"\x5a\x77")  # 'Zw' read as a little-endian word (775Ah)
#: Opcode of ``mov r32/r64, r/m`` (8B) or ``movsxd r64, r/m32`` (63) with a ``[reg+disp8]`` or ``[reg+disp32]``
#: operand.  The lookahead keeps every match one byte long, so no match can hide the start of another.
_EXPORT_READ_CANDIDATE = re.compile(b"[\x8b\x63](?=[\x40-\xbf])")


def _zw_compare(data: bytes, p: int) -> Optional[int]:
    """Start of a compare whose immediate is the ``'Zw'`` word at ``data[p:p+2]``, or ``None``.

    Accepted: ``cmp ax, 775Ah`` (66 3D), ``cmp eax, 775Ah`` (3D, after a ``movzx``) and
    ``cmp r/m16, 775Ah`` (66 [REX] 81 /7).
    """
    if p >= 2 and data[p - 2] == 0x66 and data[p - 1] == 0x3D:
        return p - 2
    if p >= 1 and data[p - 1] == 0x3D and data[p + 2:p + 4] == b"\x00\x00":
        return p - 1
    for k in range(1, 8):  # length of the ModRM/SIB/displacement bytes
        s = p - 1 - k
        if s < 1:
            break
        if data[s] != 0x81:
            continue
        decoded = _modrm(data, s + 1)
        if decoded is None or decoded[0] != k or decoded[2] != 7:
            continue
        prefix = s - 1
        if 0x40 <= data[prefix] <= 0x4F and prefix >= 1 and data[prefix - 1] == 0x66:
            return prefix - 1
        if data[prefix] == 0x66:
            return prefix
    return None


#: Register numbers of RSP and RBP: a ``[rsp+disp]`` / ``[rbp+disp]`` operand is a stack slot, not a module base.
_STACK_BASES = (4, 5)

#: ``(start, end, displacement, destination, base, index)`` of a :func:`_export_read` load; registers are
#: numbered 0-15 with the REX bits applied, ``index`` is ``None`` without one.
_ExportRead = Tuple[int, int, int, int, int, Optional[int]]


def _export_read(data: bytes, start: int) -> Optional[_ExportRead]:
    """The ``[reg+3Ch]`` (``e_lfanew``) or ``[reg+88h]`` (x64 export directory RVA) load whose opcode is at
    ``start``, or ``None``.  Loads based on RSP or RBP (stack slots) are not export-directory reads.

    A byte 40h-4Fh in front of the opcode is read as its REX prefix; it may also be the last byte of the
    previous instruction, which can only turn RSP/RBP into R12/R13 or the reverse.
    """
    decoded = _modrm(data, start + 1)
    if decoded is None:
        return None
    length, mod, reg, rm, disp = decoded
    if not ((mod == 1 and disp == 0x3C) or (mod == 2 and disp == 0x88)):
        return None
    rex = data[start - 1] if start >= 1 and 0x40 <= data[start - 1] <= 0x4F else 0
    index: Optional[int] = None
    if rm == 4:  # SIB
        sib = data[start + 2]
        base = sib & 7
        if (sib >> 3) & 7 != 4 or rex & 2:
            index = ((sib >> 3) & 7) | (8 if rex & 2 else 0)
    else:
        base = rm
    if not rex & 1 and base in _STACK_BASES:
        return None
    return (start, start + 1 + length, disp, reg | (8 if rex & 4 else 0), base | (8 if rex & 1 else 0), index)


def _is_export_read(data: bytes, m: "re.Match[bytes]") -> Optional[int]:
    """End of the :func:`_export_read` load at ``m``."""
    read = _export_read(data, m.start())
    return None if read is None else read[1]


def _chained_export_reads(reads: Iterable[_ExportRead]) -> bool:
    """Whether a ``[X+3Ch]`` load is followed by a ``[Y+88h]`` load whose base or index register is the
    first load's destination (``e_lfanew``) or base (the module), as in ``movsxd rax, [rcx+3Ch]`` followed
    by ``mov eax, [rax+rcx+88h]``: the walk from the DOS header to the export directory."""
    related: Set[int] = set()
    for _start, _end, disp, dest, base, index in reads:
        if disp == 0x3C:
            related.update((dest, base))
        elif base in related or index in related:
            return True
    return False


class _ExportReadEvidence:
    """Whether ``[lo, hi)`` holds a whole :func:`_is_export_read` load, for windows whose ``lo`` never
    decreases; every candidate byte is decoded once (as :class:`_ExtractionEvidence`).
    :meth:`chained` then tells whether that window holds a :func:`_chained_export_reads` pair."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._matches: Optional[Iterator["re.Match[bytes]"]] = None
        self._next = 0
        self._hits: Deque[_ExportRead] = deque()

    def __call__(self, lo: int, hi: int) -> bool:
        while self._hits and self._hits[0][0] < lo:
            self._hits.popleft()
        if self._next < lo:
            self._matches, self._next = _EXPORT_READ_CANDIDATE.finditer(self._data, lo), lo
        elif self._matches is None:
            self._matches = _EXPORT_READ_CANDIDATE.finditer(self._data, self._next)
        while self._next < hi:
            m = next(self._matches, None)
            if m is None:
                self._next = len(self._data) + 1
                break
            self._next = m.start() + 1
            read = _export_read(self._data, m.start())
            if read is not None:
                self._hits.append(read)
        return any(hit[0] < hi and hit[1] <= hi for hit in self._hits)

    def chained(self, hi: int) -> bool:
        """After ``self(lo, hi)``: whether ``[lo, hi)`` holds a :func:`_chained_export_reads` pair."""
        return _chained_export_reads(hit for hit in self._hits if hit[1] <= hi)


def _find_hells_gate(data: bytes, stubs: List[SyscallStub]) -> List[SyscallStub]:
    spans = sorted((s.offset, s.end) for s in stubs)
    starts = [a for a, _b in spans]

    def covered(p: int) -> bool:
        k = bisect_left(starts, p + 1) - 1
        return k >= 0 and spans[k][0] <= p < spans[k][1]

    candidates: List[Tuple[int, int, str, bool]] = []  # (start, end, how, sorted-Zw compare)

    def add(candidate: Tuple[int, int, str, bool]) -> None:
        candidates.append(candidate)
        if len(candidates) > MAX_RESOLVER_CANDIDATES:
            raise ParseError(f"more than {MAX_RESOLVER_CANDIDATES} resolver candidates; refusing to continue")

    pos = data.find(_SIGNATURE)
    while pos >= 0:
        if not covered(pos):
            start = _imm32_operand_start(data, pos)
            if start is not None:
                add((start, pos + 4, "4C 8B D1 B8 stub signature used as an immediate", False))
        pos = data.find(_SIGNATURE, pos + 1)
    for start, end in _signature_compare_clusters(data):
        if not covered(start):
            add((start, end, "byte compares against 4C 8B D1 B8", False))
    for m in _windowed_finditer(_ZW_WORD, data, 0, len(data), 2):
        start = _zw_compare(data, m.start())
        if start is not None and not covered(start):
            add((start, m.end() + (2 if data[start] == 0x3D else 0), "compares export names with 'Zw'", True))
    candidates.sort()
    found: List[SyscallStub] = []
    last_reported = -_HG_AFTER
    extraction_evidence = _ExtractionEvidence(data)  # candidates are sorted, so every lo is >= the last
    export_evidence = _ExportReadEvidence(data)
    for start, end, how, sorted_zw in candidates:
        if start < last_reported + _HG_AFTER:
            continue
        lo, hi = max(0, start - _HG_BEFORE), min(len(data), start + _HG_AFTER)
        if sorted_zw:
            if not export_evidence(lo, hi):
                continue
            if export_evidence.chained(hi):
                score, reads = 0.75, "reads the export directory ([reg+3Ch] / [reg+88h])"
            else:  # one load alone may as well be a structure field
                score, reads = 0.6, "loads [reg+3Ch] or [reg+88h] (possibly the PE header)"
            found.append(SyscallStub(start, SSN_UNKNOWN, KIND_HELLS_GATE, data[start:min(end, start + MAX_STUB_SPAN)],
                                     score, f"sorted-Zw SSN resolver: {how}; {reads}"))
            last_reported = start
            if len(found) > MAX_STUBS:
                raise ParseError(f"more than {MAX_STUBS} resolver sites; refusing to continue")
            continue
        if not extraction_evidence(lo, hi):
            continue
        evidence = [how, "reads the SSN bytes of a stub"]
        walks = _neighbour_walk_evidence(data, lo, hi)
        if walks:
            evidence.append("walks neighbouring stubs")
        found.append(SyscallStub(start, SSN_UNKNOWN, KIND_HELLS_GATE, data[start:min(end, start + MAX_STUB_SPAN)],
                                 0.85 if walks else 0.75, "Hell's Gate-style SSN resolver: " + "; ".join(evidence)))
        last_reported = start
        if len(found) > MAX_STUBS:
            raise ParseError(f"more than {MAX_STUBS} resolver sites; refusing to continue")
    return found


# --------------------------------------------------------------------------- x86

_WOW64_PRELUDE_HEAD = b"\xe8\x00\x00\x00\x00\x5a\x80\x7a"  # call $+5; pop edx; cmp byte ptr [edx+d8], i8


def _x86_filler(data: bytes, i: int) -> int:
    step = _match_any(data, i, _X86_FILLERS)
    if step:
        return step
    n = len(data)
    if i + 5 <= n and data[i] == 0xB9:  # mov ecx, imm32
        return 5
    if data.startswith(_WOW64_PRELUDE_HEAD, i) and i + 12 <= n and data[i + 10] == 0x75:
        return 12  # WoW64 ntdll self-check: ...; jne short
    return 0


def _skip_x86_fillers(data: bytes, i: int) -> int:
    for _ in range(_MAX_FILLERS):
        step = _x86_filler(data, i)
        if not step:
            break
        i += step
    return i


def _x86_transfer(data: bytes, i: int, follow_call: bool = True) -> Optional[Tuple[str, int, float, str]]:
    n = len(data)
    if data.startswith(_SYSENTER, i):
        return KIND_SYSENTER, 2, 0.85, "sysenter"
    if data.startswith(_INT2E, i):
        return KIND_INT2E, 2, 0.85, "int 2Eh"
    if data.startswith(_WOW64_FS_C0, i):
        return KIND_WOW64, 7, 0.85, "call dword ptr fs:[0C0h]"
    if 0 <= i and i + 7 <= n and data[i] == 0xBA:
        imm = _u32(data, i + 1)
        if imm == _KUSD_SYSTEMCALL:
            # Native x86 ntdll: XP SP2+ calls through the pointer, XP RTM/SP1 calls the code at 7FFE0300h.
            if data.startswith(b"\xff\x12", i + 5):
                return KIND_SYSENTER, 7, 0.8, "call dword ptr [7FFE0300h] (SharedUserData!SystemCall)"
            if data.startswith(b"\xff\xd2", i + 5):
                return KIND_SYSENTER, 7, 0.8, "mov edx, 7FFE0300h; call edx (SharedUserData!SystemCall)"
            return None
        if data.startswith(b"\xff\xd2", i + 5):
            return KIND_WOW64, 7, 0.85, f"mov edx, {imm:#x}; call edx"
        return None
    if follow_call and 0 <= i and i + 5 <= n and data[i] == 0xE8:
        target = i + 5 + _s32(data, i + 1)
        if 0 <= target < n:
            inner = _x86_transfer(data, _skip_x86_fillers(data, target), follow_call=False)
            if inner is not None and inner[0] in (KIND_SYSENTER, KIND_INT2E):
                return inner[0], 5, 0.8, f"call to a {inner[3]} helper at offset {target:#x}"
    return None


def _match_x86_at(data: bytes, p: int) -> Optional[SyscallStub]:
    if p < 0 or p + 5 > len(data) or data[p] != 0xB8:
        return None
    imm = _u32(data, p + 1)
    i = _skip_x86_fillers(data, p + 5)
    transfer = _x86_transfer(data, i)
    if transfer is None:
        return None
    kind, length, score, detail = transfer
    if kind == KIND_WOW64:
        ssn = imm & 0xFFFF
        if imm >> 16:
            detail += f"; upper 16 bits of EAX ({imm >> 16:#x}) are not part of the SSN"
    elif imm >> 16:
        return None
    else:
        ssn = imm
    return SyscallStub(p, ssn, kind, data[p:i + length], score, detail)


def _scan_x86(data: bytes) -> List[SyscallStub]:
    stubs: List[SyscallStub] = []
    last_end = 0
    count = 0
    pos = data.find(b"\xb8")
    while pos >= 0:
        count += 1
        _check_candidates(count)
        if pos >= last_end:
            stub = _match_x86_at(data, pos)
            if stub is not None:
                stubs.append(stub)
                last_end = stub.end
                if len(stubs) > MAX_STUBS:
                    raise ParseError(f"more than {MAX_STUBS} syscall stubs; refusing to continue")
        pos = data.find(b"\xb8", pos + 1)
    return stubs


# --------------------------------------------------------------------------- public API

_RANK = MappingProxyType({KIND_HELLS_GATE: 2, KIND_DYNAMIC: 1})


def _finalize(stubs: List[SyscallStub]) -> List[SyscallStub]:
    """Sort by offset and drop overlapping matches; known-SSN kinds beat ``dynamic``, which beats ``hells_gate``."""
    kept: List[SyscallStub] = []
    for stub in sorted(stubs, key=lambda s: (s.offset, _RANK.get(s.kind, 0))):
        rank = _RANK.get(stub.kind, 0)
        # kept is sorted and non-overlapping, so only its last entry can overlap this stub
        while kept and kept[-1].end > stub.offset and rank < _RANK.get(kept[-1].kind, 0):
            kept.pop()
        if kept and kept[-1].end > stub.offset:
            continue
        kept.append(stub)
    return kept


def detect_stubs(data: BytesLike, arch: str = "x64", *, base: int = 0, recover_hooked: bool = True,
                 find_resolvers: bool = True) -> List[SyscallStub]:
    """Find syscall stubs in ``data``.

    ``base`` is the address of ``data[0]``; it is only used to follow
    absolute jump targets (``jmp [rip+X]`` pointers, ``mov reg, imm64``).
    ``recover_hooked`` enables the neighbour walk for hooked x64 stubs and
    ``find_resolvers`` the Hell's Gate resolver heuristic (x64 only).
    """
    if not isinstance(base, int) or base < 0:
        raise ValueError("base must be a non-negative integer")
    buf = as_bytes(data, limit=MAX_SCAN_BYTES)
    if normalize_arch(arch) == "x86":
        return _finalize(_scan_x86(buf))
    stubs = _scan_x64(buf, base)
    if recover_hooked:
        stubs = _recover_hooked(buf, stubs)
    if find_resolvers:
        stubs = stubs + _find_hells_gate(buf, stubs)
    return _finalize(stubs)


_TRANSFER_SITE_RE = MappingProxyType({
    "x64": re.compile(re.escape(_SYSCALL) + b"|" + re.escape(_INT2E)),
    "x86": re.compile(re.escape(_SYSENTER) + b"|" + re.escape(_INT2E)),
})


def find_transfer_sites(data: BytesLike, arch: str = "x64", *, stubs: Iterable[SyscallStub] = (),
                        limit: int = MAX_TRANSFER_SITES) -> Tuple[List[int], bool]:
    """Offsets of ``syscall`` / ``int 2Eh`` (x64) or ``sysenter`` / ``int 2Eh`` (x86) byte sequences that no
    stub in ``stubs`` explains, in ascending order, and whether ``limit`` stopped the search.

    ``stubs`` may hold :class:`SyscallStub` objects or anything else with an ``offset`` relative to
    ``data`` (such as resolved findings).  A sequence is explained when it starts within :data:`MAX_STUB_SPAN` bytes after a stub's offset (this
    covers the stub itself, ntdll's trailing ``int 2Eh`` path and the ``syscall`` of a hooked slot).
    ``hells_gate`` resolver findings contain no transfer instruction, so they explain nothing.  The
    offsets are raw byte matches, not decoded instructions: callers that can disassemble should keep only
    those at instruction starts.
    """
    if not isinstance(limit, int) or limit < 0:
        raise ValueError("limit must be a non-negative integer")
    buf = as_bytes(data, limit=MAX_SCAN_BYTES)
    pattern = _TRANSFER_SITE_RE[normalize_arch(arch)]
    windows = merge_windows((s.offset, s.offset + MAX_STUB_SPAN) for s in stubs
                            if getattr(s, "kind", None) != KIND_HELLS_GATE)
    starts = [a for a, _b in windows]
    sites: List[int] = []
    for m in _windowed_finditer(pattern, buf, 0, len(buf), 2):
        p = m.start()
        k = bisect_left(starts, p + 1) - 1
        if k >= 0 and p < windows[k][1]:
            continue
        if len(sites) >= limit:
            return sites, True
        sites.append(p)
    return sites, False


def merge_windows(windows: Iterable[Tuple[int, int]]) -> List[Tuple[int, int]]:
    """Sorted, non-overlapping union of the half-open ``(start, end)`` windows."""
    merged: List[Tuple[int, int]] = []
    for start, end in sorted(w for w in windows if w[1] > w[0]):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def match_stub_at(data: BytesLike, offset: int = 0, arch: str = "x64", *, base: int = 0) -> Optional[SyscallStub]:
    """Match one stub that starts exactly at ``offset`` (no scanning, no heuristics).

    Used to read the SSN of an exported ``Nt*``/``Zw*`` function.
    """
    buf = as_bytes(data, limit=MAX_SCAN_BYTES)
    x86 = normalize_arch(arch) == "x86"
    if not isinstance(offset, int) or offset < 0 or offset >= len(buf):
        return None
    if x86:
        return _match_x86_at(buf, offset)
    if _is_prologue(buf, offset):
        attempts = (_match_x64_immediate, _match_x64_dynamic)
        prologue = offset
    else:
        load, _ssn = _ssn_load(buf, offset)
        if not load or not _is_prologue(buf, offset + load):
            return None
        attempts = (_match_x64_immediate,)
        prologue = offset + load
    for attempt in attempts:
        stub = attempt(buf, prologue, base)
        if stub is not None and stub.offset == offset:
            return stub
    return None
