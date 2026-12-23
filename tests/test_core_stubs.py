"""Known-answer and negative tests for core.stubs."""

import os
import random
import types

import pytest

from syscall_resolver.core import stubs as S
from syscall_resolver.core.errors import ParseError
from syscall_resolver.core.scanner import scan_syscalls
from syscall_resolver.core.ssn_table import SsnDatabase
from synth import (BYTE_COMPARE_RESOLVER, ORDINARY_CODE_NOT_A_STUB, jmp_stub, u32, wow64_fs_stub, wow64_stub,
                   x64_stub_win10, x64_stub_win7, x86_int2e_stub, x86_native_stub)

# Synthetic test vectors, assembled in synth.py from the documented instruction encodings (no bytes are
# taken from a Windows file).
DIRECT_STUB_X64 = x64_stub_win10(0x18)[:24]  # mov r10, rcx; mov eax, 18h; test ...; jne; syscall; ret; int 2Eh; ret
WIN32K_STUB_X64 = x64_stub_win10(0x15DB)[:24]  # an SSN in the win32k range (0x1000 and above)
JUMP_INSTEAD_OF_SYSCALL = jmp_stub(0xFFF91234, pad=11)  # an Nt* export that jumps elsewhere (16 bytes)
WOW64_STUB_WITH_HIGH_BITS = wow64_stub(1, high=3, ret=4)
WOW64_SELF_CHECKING_STUB = wow64_fs_stub(0x2C, marker=0x3A, ret=0x10)

PAD = b"\xcc" * 8
#: Opt-in wall-clock benchmark bounds (machine dependent); without it only algorithmic regressions are caught.
PERF = os.environ.get("SYSCALL_RESOLVER_PERF") == "1"


def only(stubs):
    assert len(stubs) == 1, stubs
    return stubs[0]


# --------------------------------------------------------------------------- x64 direct


def test_ntdll_layout_stub():
    stub = only(S.detect_stubs(PAD + DIRECT_STUB_X64 + PAD))
    assert (stub.offset, stub.ssn, stub.kind, stub.score, stub.detail) == (8, 0x18, "direct", 0.95, "syscall")
    assert stub.instruction_bytes == DIRECT_STUB_X64[:20]
    assert stub.end == 28 and stub.ssn_known


def test_win32u_layout_stub_has_win32k_ssn():
    assert only(S.detect_stubs(WIN32K_STUB_X64)).ssn == 0x15DB


def test_windows7_style_stub():
    stub = only(S.detect_stubs(PAD + x64_stub_win7(0x0F)))
    assert (stub.offset, stub.ssn, stub.kind, stub.score) == (8, 0x0F, "direct", 0.95)
    assert stub.instruction_bytes == bytes.fromhex("4c 8b d1 b8 0f 00 00 00 0f 05")


def test_int2e_transfer_on_x64():
    stub = only(S.detect_stubs(bytes.fromhex("4c 8b d1 b8 26 00 00 00 cd 2e c3")))
    assert (stub.ssn, stub.kind, stub.detail, stub.score) == (0x26, "direct", "int 2Eh", 0.9)


@pytest.mark.parametrize("code, offset", [
    ("49 89 ca b8 18 00 00 00 0f 05 c3", 0),  # NASM encoding of mov r10, rcx
    ("b8 18 00 00 00 4c 8b d1 0f 05 c3", 0),  # mov eax first
    ("4c 8b d1 b8 18 00 00 00 90 0f 1f 00 66 90 0f 1f 40 00 0f 05", 0),  # four padding instructions
    ("cc cc b8 18 00 00 00 49 89 ca 0f 05", 2),
])
def test_non_canonical_direct_stubs_score_lower(code, offset):
    stub = only(S.detect_stubs(bytes.fromhex(code)))
    assert (stub.offset, stub.ssn, stub.kind, stub.score) == (offset, 0x18, "direct", 0.9)


@pytest.mark.parametrize("code", [
    "4c 8b d1 b8 18 00 01 00 0f 05",  # upper 16 bits of the immediate set
    "4c 8b d0 b8 18 00 00 00 0f 05",  # mov r10, rax
    "4c 8b d1 b8 18 00 00 00 0f 06",  # clts, not syscall
    "4c 8b d1 b8 18 00 00 00 75 04 0f 05",  # jne with an unexpected displacement
    "4c 8b d1 b8 18 00 00 00 90 90 90 90 90 0f 05",  # five padding instructions
    "4c 8b d1 b8 18 00 00",  # truncated immediate
    "4c 8b d1 b8 18 00 00 00 0f",  # truncated syscall
    "4c 8b d1 8b c0 0f 05",  # mov eax, eax is not a load
    "4c 8b d1 41 ff e3",  # bare mov r10, rcx; jmp r11
    "b8 18 00 00 00 0f 05",  # no mov r10, rcx at all
])
def test_lookalikes_are_rejected(code):
    assert S.detect_stubs(bytes.fromhex(code)) == []


def test_an_export_that_jumps_away_is_not_a_stub():
    assert S.detect_stubs(JUMP_INSTEAD_OF_SYSCALL * 4) == []


def test_ordinary_mov_r10_rcx_code_is_not_reported():
    # Regression: ordinary code "mov r10, rcx; mov eax, 1" (as compilers emit it) is not a stub.
    assert S.detect_stubs(ORDINARY_CODE_NOT_A_STUB + bytes.fromhex("0f b6 40 04 c3")) == []


def test_several_stubs_are_reported_in_order():
    data = b"".join(x64_stub_win10(ssn) for ssn in (7, 3, 9))
    assert [(s.offset, s.ssn) for s in S.detect_stubs(data)] == [(0, 7), (32, 3), (64, 9)]


# --------------------------------------------------------------------------- x64 indirect

STUB_HEAD = bytes.fromhex("4c 8b d1 b8 18 00 00 00")


@pytest.mark.parametrize("tail, detail", [
    ("41 ff e3", "jmp r11"),
    ("41 ff e7", "jmp r15"),
    ("ff e0", "jmp rax"),
])
def test_register_jumps(tail, detail):
    stub = only(S.detect_stubs(STUB_HEAD + bytes.fromhex(tail)))
    assert (stub.ssn, stub.kind, stub.score, stub.detail) == (0x18, "indirect", 0.8, detail)
    assert stub.instruction_bytes == STUB_HEAD + bytes.fromhex(tail)


def test_jmp_rel32_to_gadget_in_buffer():
    gadget_at = 40
    data = bytearray(STUB_HEAD + b"\xe9" + u32(gadget_at - 13) + b"\xcc" * 64)
    data[gadget_at:gadget_at + 3] = b"\x0f\x05\xc3"
    stub = only(S.detect_stubs(bytes(data), find_resolvers=False))
    assert (stub.kind, stub.score) == ("indirect", 0.9)
    assert "gadget at offset 0x28" in stub.detail


def test_jmp_rel32_to_non_gadget_and_outside():
    inside = only(S.detect_stubs(STUB_HEAD + b"\xe9" + u32(2) + b"\x90" * 8))
    assert (inside.kind, inside.score) == ("indirect", 0.6)
    outside = only(S.detect_stubs(STUB_HEAD + b"\xe9" + u32(0x7FFF0000)))
    assert (outside.kind, outside.score) == ("indirect", 0.8)
    assert "outside" in outside.detail


def test_jmp_rip_pointer_zero_means_runtime_target():
    stub = only(S.detect_stubs(STUB_HEAD + b"\xff\x25" + u32(2) + b"\xcc\xcc" + b"\x00" * 8))
    assert (stub.kind, stub.score) == ("indirect", 0.8)
    assert "run time" in stub.detail
    assert stub.instruction_bytes == STUB_HEAD + b"\xff\x25" + u32(2)


def test_jmp_rip_pointer_followed_with_base():
    base = 0x180000000
    data = bytearray(STUB_HEAD + b"\xff\x25" + u32(0) + b"\x00" * 8 + b"\xcc" * 8 + b"\x0f\x05\xc3")
    data[14:22] = (base + 30).to_bytes(8, "little")
    stub = only(S.detect_stubs(bytes(data), base=base))
    assert (stub.kind, stub.score) == ("indirect", 0.9)
    # Without the right base the same pointer lands outside the buffer.
    assert only(S.detect_stubs(bytes(data))).score == 0.8


def test_jmp_rip_pointer_slot_outside_buffer():
    stub = only(S.detect_stubs(STUB_HEAD + b"\xff\x25" + u32(0x1000)))
    assert (stub.kind, stub.score) == ("indirect", 0.8)
    assert "outside" in stub.detail


def test_mov_imm64_then_jmp_same_register():
    base = 0x7FF600000000
    gadget = 40
    data = bytearray(STUB_HEAD + b"\x49\xbb" + (base + gadget).to_bytes(8, "little") + b"\x41\xff\xe3" + b"\xcc" * 32)
    data[gadget:gadget + 3] = b"\x0f\x05\xc3"
    stub = only(S.detect_stubs(bytes(data), base=base))
    assert (stub.kind, stub.score) == ("indirect", 0.9)
    assert stub.detail.startswith("mov r11, imm64; jmp r11")
    rax = only(S.detect_stubs(STUB_HEAD + b"\x48\xb8" + (0x1234).to_bytes(8, "little") + b"\xff\xe0"))
    assert (rax.kind, rax.score) == ("indirect", 0.8)
    assert rax.detail.startswith("mov rax, imm64; jmp rax")


def test_mov_imm64_then_jmp_other_register_is_rejected():
    assert S.detect_stubs(STUB_HEAD + b"\x49\xbb" + b"\x00" * 8 + b"\x41\xff\xe2") == []


# --------------------------------------------------------------------------- x64 dynamic (run-time SSN)


@pytest.mark.parametrize("code, score, offset", [
    ("4c 8b d1 8b 05 38 21 00 00 0f 05 c3", 0.7, 0),  # mov eax, [rip+X] (the shape of Hell's Gate's HellDescent)
    ("8b 05 10 00 00 00 4c 8b d1 0f 05 c3", 0.7, 0),  # load placed before mov r10, rcx
    ("4c 8b d1 8b c1 0f 05 c3", 0.7, 0),  # mov eax, ecx
    ("4c 8b d1 41 8b c3 0f 05 c3", 0.7, 0),  # mov eax, r11d
    ("4c 8b d1 0f b7 05 00 01 00 00 0f 05", 0.7, 0),  # movzx eax, word ptr [rip+X]
    ("4c 8b d1 0f 05 c3", 0.6, 0),  # SysWhispers2: EAX comes from a call before the stub
    ("cc 4c 8b d1 cd 2e", 0.6, 1),
])
def test_dynamic_ssn_stubs(code, score, offset):
    stub = only(S.detect_stubs(bytes.fromhex(code)))
    assert (stub.kind, stub.ssn, stub.score, stub.offset) == ("dynamic", S.SSN_UNKNOWN, score, offset)
    assert not stub.ssn_known


def test_dynamic_stub_with_jump():
    stub = only(S.detect_stubs(bytes.fromhex("4c 8b d1 8b 05 00 01 00 00 41 ff e3")))
    assert (stub.kind, stub.score) == ("dynamic", 0.6)
    assert stub.detail.endswith("jmp r11")


# --------------------------------------------------------------------------- hooked stubs


def stub_array(first_ssn, count, stub=x64_stub_win10):
    return bytearray(b"".join(stub(first_ssn + i) for i in range(count)))


def by_offset(stubs):
    return {s.offset: s for s in stubs}


def test_hooked_stubs_inferred_from_neighbours():
    data = stub_array(0x20, 8)
    data[3 * 32:3 * 32 + 5] = b"\xe9" + u32(0x1000)  # jmp rel32 at +0
    data[4 * 32:4 * 32 + 14] = b"\xff\x25" + u32(0) + (0x7FF612340000).to_bytes(8, "little")  # jmp [rip] at +0
    data[6 * 32 + 8:6 * 32 + 13] = b"\xe9" + u32(0x2000)  # jump placed after mov eax
    found = by_offset(S.detect_stubs(bytes(data)))
    assert [found[i * 32].kind for i in range(8)] == [
        "direct", "direct", "direct", "hooked", "hooked", "direct", "hooked", "direct"]
    assert [found[i * 32].ssn for i in range(8)] == list(range(0x20, 0x28))
    assert found[96].score == 0.8 and "both neighbours agree" in found[96].detail
    assert found[96].instruction_bytes == data[96:101]
    assert found[128].detail.startswith("jmp qword ptr [rip+disp32] at +0")
    assert found[192].score == 0.85 and found[192].detail.startswith("jmp rel32 at +8; the intact immediate SSN")
    assert found[192].instruction_bytes == bytes(data[192:205])


@pytest.mark.parametrize("hook, description", [
    (b"\x48\xb8" + b"\x11" * 8 + b"\xff\xe0", "mov rax, imm64; jmp rax at +0"),
    (b"\x49\xbb" + b"\x11" * 8 + b"\x41\xff\xe3", "mov r11, imm64; jmp r11 at +0"),
    (b"\x68" + u32(0x12345678) + b"\xc3", "push imm32; ret at +0"),
    (b"\x4c\x8b\xd1\xe9" + u32(0x100), "jmp rel32 at +3"),
    (b"\x4c\x8b\xd1\xb8\x23\x00\x00\x00\xff\x25" + u32(0), "jmp qword ptr [rip+disp32] at +8"),
])
def test_hook_shapes(hook, description):
    data = stub_array(0x20, 6)
    data[3 * 32:3 * 32 + len(hook)] = hook
    stub = by_offset(S.detect_stubs(bytes(data)))[96]
    assert (stub.kind, stub.ssn) == ("hooked", 0x23)
    assert description in stub.detail


def test_hooked_first_slot_is_one_sided():
    data = stub_array(0x20, 5)
    data[0:5] = b"\xe9" + u32(0x1000)
    stub = by_offset(S.detect_stubs(bytes(data)))[0]
    assert (stub.kind, stub.ssn, stub.score) == ("hooked", 0x20, 0.7)
    assert "one neighbour" in stub.detail


def test_windows7_stride_is_detected():
    data = stub_array(0x50, 6, x64_stub_win7)
    data[2 * 16:2 * 16 + 5] = b"\xe9" + u32(0x1000)
    stub = by_offset(S.detect_stubs(bytes(data)))[32]
    assert (stub.kind, stub.ssn) == ("hooked", 0x52)
    assert "stride 0x10" in stub.detail


def test_hook_that_also_destroyed_syscall_is_not_recovered():
    data = stub_array(0x20, 7)
    data[3 * 32:4 * 32] = b"\xe9" + u32(0x1000) + b"\xcc" * 27
    data[4 * 32:4 * 32 + 5] = b"\xe9" + u32(0x1000)
    found = by_offset(S.detect_stubs(bytes(data)))
    assert 96 not in found
    assert (found[128].kind, found[128].ssn, found[128].score) == ("hooked", 0x24, 0.7)


def test_inconsistent_numbering_is_not_trusted():
    data = stub_array(0x20, 3) + stub_array(0x30, 1) + stub_array(0x31, 3)
    data[3 * 32:3 * 32 + 5] = b"\xe9" + u32(0x1000)  # slot between SSN 0x22 and 0x31: numbering jumps
    assert 96 not in by_offset(S.detect_stubs(bytes(data)))


def test_conflicting_one_sided_walks_are_rejected(monkeypatch):
    monkeypatch.setattr(S, "_MAX_WALK", 2)
    data = stub_array(0x10, 3) + stub_array(0x20, 3) + stub_array(0x40, 3)
    for slot in (3, 4, 5):  # three hooked slots; walks of length 2 from both sides meet in slot 4
        data[slot * 32:slot * 32 + 5] = b"\xe9" + u32(0x1000)
    found = by_offset(S.detect_stubs(bytes(data)))
    assert (found[96].kind, found[96].ssn) == ("hooked", 0x13)
    assert 128 not in found
    assert (found[160].kind, found[160].ssn) == ("hooked", 0x3F)


def test_no_recovery_without_a_regular_stub_array():
    data = bytearray(x64_stub_win10(5) + b"\xcc" * 32 + x64_stub_win10(9))
    data[32:37] = b"\xe9" + u32(0x10)
    assert [s.kind for s in S.detect_stubs(bytes(data))] == ["direct", "direct"]
    hooked = stub_array(0x20, 6)
    hooked[64:69] = b"\xe9" + u32(0x10)
    assert all(s.kind == "direct" for s in S.detect_stubs(bytes(hooked), recover_hooked=False))


# --------------------------------------------------------------------------- Hell's Gate resolvers

SSN_EXTRACT = bytes.fromhex("0f b6 50 05 0f b6 40 04 c1 e2 08 0b c2 c3")  # movzx edx,[rax+5]; movzx eax,[rax+4]
WALK = bytes.fromhex("48 83 c0 20 80 38 e9")  # add rax, 20h; cmp byte ptr [rax], 0E9h


@pytest.mark.parametrize("head, start", [
    ("81 38 4c 8b d1 b8", 0),  # cmp dword ptr [rax], 0B8D18B4Ch
    ("81 7c 24 08 4c 8b d1 b8", 0),  # cmp dword ptr [rsp+8], imm32
    ("3d 4c 8b d1 b8", 0),  # cmp eax, imm32
    ("b9 4c 8b d1 b8", 0),  # mov ecx, imm32
    ("68 4c 8b d1 b8", 0),  # push imm32
    ("c7 45 f0 4c 8b d1 b8", 0),  # mov dword ptr [rbp-10h], imm32
    ("41 81 38 4c 8b d1 b8", 1),  # REX prefix: reported at the opcode
])
def test_signature_constant_with_ssn_extraction(head, start):
    stub = only(S.detect_stubs(bytes.fromhex(head) + bytes.fromhex("75 10") + SSN_EXTRACT))
    assert (stub.kind, stub.ssn, stub.offset, stub.score) == ("hells_gate", S.SSN_UNKNOWN, start, 0.75)
    assert "used as an immediate" in stub.detail and "reads the SSN bytes" in stub.detail


def test_signature_with_extraction_and_neighbour_walk():
    stub = only(S.detect_stubs(bytes.fromhex("81 38 4c 8b d1 b8 75 10") + WALK + SSN_EXTRACT))
    assert (stub.kind, stub.score) == ("hells_gate", 0.85)
    assert stub.detail.endswith("walks neighbouring stubs")


def test_byte_compare_form():
    stub = only(S.detect_stubs(bytes.fromhex("90 90 90 90") + BYTE_COMPARE_RESOLVER))
    assert (stub.kind, stub.offset, stub.score) == ("hells_gate", 4, 0.75)
    assert "byte compares" in stub.detail
    assert stub.instruction_bytes == BYTE_COMPARE_RESOLVER[:21]


@pytest.mark.parametrize("code", [
    BYTE_COMPARE_RESOLVER.replace(bytes.fromhex("80 7a 02 d1"), bytes.fromhex("80 7a 02 d2")),  # 3 of 4 constants
    bytes.fromhex("81 38 4c 8b d1 b8 75 04") + WALK + b"\xc3",  # walking but no SSN extraction
    bytes.fromhex("05 4c 8b d1 b8 75 04") + SSN_EXTRACT,  # add eax, imm32 is not a resolver form
    b"\x4c\x8b\xd1\xb8" + SSN_EXTRACT,  # bare signature bytes (e.g. a data array)
    ORDINARY_CODE_NOT_A_STUB + SSN_EXTRACT,
])
def test_resolver_negatives(code):
    assert [s for s in S.detect_stubs(code) if s.kind == "hells_gate"] == []


def test_resolver_detection_can_be_disabled_and_is_x64_only():
    code = bytes.fromhex("81 38 4c 8b d1 b8 75 10") + SSN_EXTRACT
    assert S.detect_stubs(code, find_resolvers=False) == []
    assert S.detect_stubs(code, "x86") == []


def test_nearby_resolver_signatures_are_reported_once():
    code = bytes.fromhex("81 38 4c 8b d1 b8 75 10") + SSN_EXTRACT
    assert len(S.detect_stubs(code + code)) == 1
    assert len(S.detect_stubs(code + b"\x90" * 200 + code)) == 2


@pytest.mark.parametrize("extract", [
    "0f b7 48 04",  # movzx ecx, word ptr [rax+4]
    "8a 48 05",  # mov cl, byte ptr [rax+5]
    "66 8b 48 04",  # mov cx, word ptr [rax+4]
    "66 41 8b 48 04",  # mov cx, word ptr [r8+4]
    "80 78 06 00",  # cmp byte ptr [rax+6], 0
])
def test_ssn_extraction_variants(extract):
    stub = only(S.detect_stubs(bytes.fromhex("3d 4c 8b d1 b8 75 08") + bytes.fromhex(extract) + b"\xc3"))
    assert stub.kind == "hells_gate"


@pytest.mark.parametrize("walk", ["48 c1 e1 05", "48 6b c9 20", "3c e9", "48 83 e8 20"])
def test_walk_variants(walk):
    code = bytes.fromhex("3d 4c 8b d1 b8 75 08") + bytes.fromhex(walk) + SSN_EXTRACT
    assert only(S.detect_stubs(code)).score == 0.85


# --------------------------------------------------------------------------- x86


def test_windows10_native_x86_stub():
    stub = only(S.detect_stubs(PAD + x86_native_stub(0x55), "x86"))
    assert (stub.offset, stub.ssn, stub.kind, stub.score) == (8, 0x55, "sysenter", 0.8)
    assert stub.instruction_bytes == x86_native_stub(0x55)[:10]
    assert "helper at offset 0x15" in stub.detail


@pytest.mark.parametrize("code, kind, score, ssn", [
    ("b8 18 00 00 00 8b d4 0f 34 c3", "sysenter", 0.85, 0x18),
    ("b8 18 00 00 00 89 e2 0f 34 c3", "sysenter", 0.85, 0x18),
    ("b8 18 00 00 00 ba 00 03 fe 7f ff 12 c2 08 00", "sysenter", 0.8, 0x18),
    ("b8 18 00 00 00 b9 00 00 00 00 8d 54 24 04 64 ff 15 c0 00 00 00 83 c4 04 c2 14 00", "wow64", 0.85, 0x18),
    ("b8 18 00 00 00 33 c9 8d 54 24 04 64 ff 15 c0 00 00 00", "wow64", 0.85, 0x18),
])
def test_x86_stub_shapes(code, kind, score, ssn):
    stub = only(S.detect_stubs(bytes.fromhex(code), "x86"))
    assert (stub.kind, stub.score, stub.ssn) == (kind, score, ssn)


def test_int2e_stub():
    stub = only(S.detect_stubs(x86_int2e_stub(0x3A), "i386"))
    assert (stub.kind, stub.ssn, stub.score) == ("int2e", 0x3A, 0.85)


def test_int2e_through_call():
    code = b"\xb8" + u32(0x12) + b"\xe8\x03\x00\x00\x00\xc2\x08\x00\x8d\x54\x24\x04\xcd\x2e\xc3"
    stub = only(S.detect_stubs(code, "x86"))
    assert (stub.kind, stub.score) == ("int2e", 0.8)


def test_wow64_stub_low_word_is_the_ssn():
    stub = only(S.detect_stubs(WOW64_STUB_WITH_HIGH_BITS * 1, "x86"))
    assert (stub.kind, stub.ssn) == ("wow64", 1)
    assert stub.detail == "mov edx, 0x6b401230; call edx; upper 16 bits of EAX (0x3) are not part of the SSN"


def test_wow64_self_checking_stub():
    stub = only(S.detect_stubs(WOW64_SELF_CHECKING_STUB, "x86"))
    assert (stub.kind, stub.ssn, stub.detail) == ("wow64", 0x2C, "call dword ptr fs:[0C0h]")
    assert stub.instruction_bytes == WOW64_SELF_CHECKING_STUB[:24]


def test_wow64_array():
    data = b"".join(wow64_stub(ssn, high=ssn % 4) for ssn in range(10))
    assert [(s.offset, s.ssn, s.kind) for s in S.detect_stubs(data, "x86")] == [
        (16 * i, i, "wow64") for i in range(10)]


@pytest.mark.parametrize("code", [
    "b8 18 00 01 00 0f 34",  # upper bits set on a native stub
    "b8 18 00 00 00 0f 35",  # sysexit
    "b8 18 00 00 00 ba 00 00 00 00 ff d3",  # call ebx
    "b8 18 00 00 00 ba 01 03 fe 7f ff 12",  # call [edx] with the wrong address
    "b8 18 00 00 00 e8 03 00 00 00 c2 08 00 90 90 c3",  # call to something else
    "b8 18 00 00 00 e8 00 00 00 80",  # call outside the buffer
    "b8 18 00 00 00 e8 00 00 00 00 e8 00 00 00 00 0f 34",  # helpers are followed one level only
    "b8 18 00 00",  # truncated
])
def test_x86_lookalikes_are_rejected(code):
    assert S.detect_stubs(bytes.fromhex(code), "x86") == []


def test_x64_stubs_are_not_reported_in_x86_mode():
    assert S.detect_stubs(DIRECT_STUB_X64, "x86") == []


# --------------------------------------------------------------------------- match_stub_at


def test_match_stub_at_exact_offsets():
    data = PAD + DIRECT_STUB_X64
    assert S.match_stub_at(data, 8).ssn == 0x18
    assert S.match_stub_at(data, 9) is None
    assert S.match_stub_at(data, 0) is None
    assert S.match_stub_at(data, len(data)) is None
    assert S.match_stub_at(data, -1) is None


def test_match_stub_at_forms():
    assert S.match_stub_at(bytes.fromhex("b8 18 00 00 00 4c 8b d1 0f 05"), 0).ssn == 0x18
    assert S.match_stub_at(bytes.fromhex("b8 18 00 00 00 4c 8b d1 0f 06"), 0) is None
    assert S.match_stub_at(bytes.fromhex("4c 8b d1 8b 05 00 00 00 00 0f 05"), 0).kind == "dynamic"
    # a load in front of the prologue makes the stub start earlier, so it does not start at 6
    assert S.match_stub_at(bytes.fromhex("8b 05 00 00 00 00 4c 8b d1 0f 05"), 6) is None
    assert S.match_stub_at(bytes.fromhex("90 90 90"), 0) is None
    assert S.match_stub_at(x86_native_stub(7), 0, "x86").ssn == 7
    assert S.match_stub_at(x86_native_stub(7), 1, "x86") is None


# --------------------------------------------------------------------------- API contract


@pytest.mark.parametrize("alias, expected", [
    ("x64", "x64"), ("X86_64", "x64"), (" amd64 ", "x64"), ("x86-64", "x64"),
    ("x86", "x86"), ("i386", "x86"), ("i686", "x86"), ("IA32", "x86"),
])
def test_normalize_arch(alias, expected):
    assert S.normalize_arch(alias) == expected


@pytest.mark.parametrize("bad", ["arm64", "", None, 64])
def test_unsupported_arch(bad):
    with pytest.raises(ValueError):
        S.normalize_arch(bad)
    with pytest.raises(ValueError):
        S.detect_stubs(b"", bad)


def test_input_types_and_base():
    for data in (bytearray(DIRECT_STUB_X64), memoryview(DIRECT_STUB_X64)):
        assert only(S.detect_stubs(data)).ssn == 0x18
    with pytest.raises(TypeError):
        S.detect_stubs("4c8bd1")
    with pytest.raises(ValueError):
        S.detect_stubs(b"", base=-1)
    assert S.detect_stubs(b"") == [] and S.detect_stubs(b"", "x86") == []


def test_hard_caps(monkeypatch):
    monkeypatch.setattr(S, "MAX_SCAN_BYTES", 16)
    with pytest.raises(ParseError):
        S.detect_stubs(b"\x00" * 17)
    monkeypatch.setattr(S, "MAX_SCAN_BYTES", 1 << 20)
    monkeypatch.setattr(S, "MAX_STUBS", 2)
    with pytest.raises(ParseError):
        S.detect_stubs(x64_stub_win7(1) * 3)
    with pytest.raises(ParseError):
        S.detect_stubs(x86_int2e_stub(1) * 3, "x86")
    with pytest.raises(ParseError):
        S.detect_stubs((bytes.fromhex("81 38 4c 8b d1 b8 75 10") + SSN_EXTRACT + b"\x90" * 200) * 3)


def test_hooked_recovery_counts_toward_the_stub_cap(monkeypatch):
    # Slots hooked at +0 are invisible to the prologue scan, so only hooked recovery can enforce the cap.
    data = stub_array(0, 200)
    for i in range(200):
        if i % 512 >= 3:
            data[i * 32:i * 32 + 5] = b"\xe9" + u32(0x1000)
    monkeypatch.setattr(S, "MAX_STUBS", 200)
    found = S.detect_stubs(bytes(data), find_resolvers=False)
    assert len(found) == 200 and sum(s.kind == "hooked" for s in found) == 197
    monkeypatch.setattr(S, "MAX_STUBS", 199)  # 3 clean + 197 hooked results: over the cap at the end
    with pytest.raises(ParseError, match="syscall stubs"):
        S.detect_stubs(bytes(data), find_resolvers=False)
    monkeypatch.setattr(S, "MAX_STUBS", 100)  # the recovered slots alone exceed it: stopped while merging walks
    with pytest.raises(ParseError, match="syscall stubs"):
        S.detect_stubs(bytes(data), find_resolvers=False)


def test_work_caps_bound_pathological_input(monkeypatch):
    monkeypatch.setattr(S, "MAX_CANDIDATES", 10)
    S.detect_stubs(b"\x4c\x8b\xd1" * 10)  # exactly at the cap
    with pytest.raises(ParseError, match="candidate stub positions"):
        S.detect_stubs(b"\x4c\x8b\xd1" * 11)
    with pytest.raises(ParseError, match="candidate stub positions"):
        S.detect_stubs(b"\xb8" * 11, "x86")
    monkeypatch.setattr(S, "MAX_RESOLVER_CANDIDATES", 3)
    with pytest.raises(ParseError, match="resolver candidates"):
        S.detect_stubs(b"\x3d\x4c\x8b\xd1\xb8" * 4)
    clusters = bytes.fromhex("80 38 4c 80 38 8b 80 38 d1 80 38 b8")
    assert S.detect_stubs(clusters * 3) == []
    with pytest.raises(ParseError, match="resolver candidates"):
        S.detect_stubs(clusters * 4)


def test_pathological_inputs_finish_quickly():
    import time

    for data, arch in ((b"\x4c\x8b\xd1" * 50_000, "x64"), (b"\xb8" * 200_000, "x86"),
                       (b"\x3d\x4c\x8b\xd1\xb8" * 20_000, "x64"), (bytes.fromhex("80 38 4c 80 38 8b 80 38 d1 80 38 b8")
                                                                   * 10_000, "x64"),
                       (b"\x4c\x8b\xd1\x0f\x05" * 40_000, "x64")):
        started = time.perf_counter()
        try:
            S.detect_stubs(data, arch)
        except ParseError:
            pass
        elapsed = time.perf_counter() - started
        if PERF:
            assert elapsed < 60, arch  # an algorithmic regression, not a slow machine
            assert elapsed < 20, arch  # opt-in benchmark bound


def hooked_array(slots):
    data = stub_array(0, slots)
    for i in range(slots):
        if i % 512 >= 3:  # three clean stubs, then 509 slots hooked by a jmp after "mov eax, SSN"
            data[i * 32 + 8:i * 32 + 13] = b"\xe9" + u32(0x1000)
    return bytes(data)


def test_hooked_recovery_time_is_linear():
    # Regression: replacing recovered stubs with list.index() made this input take minutes (quadratic).
    import time

    # The ratio is taken over CPU time (time.process_time) rather than wall-clock time: CPU time counts only
    # this process's own work, so a parallel test run or a busy machine cannot stretch one measurement
    # against the other and fake a super-linear ratio.
    small = hooked_array(8_000)
    started = time.process_time()
    S.detect_stubs(small, find_resolvers=False)
    small_time = time.process_time() - started
    slots = 32_000
    data = hooked_array(slots)
    started = time.process_time()
    wall_started = time.perf_counter()
    found = S.detect_stubs(data, find_resolvers=False)
    wall_time = time.perf_counter() - wall_started
    large_time = time.process_time() - started
    # Four times the input costs about four times the time; the quadratic regression cost about 16 times.
    if PERF:
        assert large_time < 8 * small_time + 2 and large_time < 60, (small_time, large_time)
        assert wall_time < 8  # opt-in wall-clock benchmark bound
    assert [(s.offset, s.ssn) for s in found] == [(i * 32, i % 0x10000) for i in range(slots)]
    assert sum(s.kind == "hooked" for s in found) == slots - 3 * 63


def test_overlapping_matches_prefer_known_ssn():
    known = S.SyscallStub(10, 5, "direct", b"\x00" * 20)
    dynamic = S.SyscallStub(4, -1, "dynamic", b"\x00" * 10)
    resolver = S.SyscallStub(25, -1, "hells_gate", b"\x00" * 8)
    later = S.SyscallStub(30, 6, "direct", b"\x00" * 4)
    assert S._finalize([resolver, dynamic, later, known]) == [known, later]


def test_kinds_are_documented_constants():
    assert set(S.STUB_KINDS) == {"direct", "indirect", "hooked", "dynamic", "hells_gate", "sysenter", "int2e",
                                 "wow64"}
    assert S.MAX_STUB_SPAN >= max(len(x64_stub_win10(0)), len(WOW64_SELF_CHECKING_STUB))


# --------------------------------------------------------------------------- windowed regular-expression searches

WINDOW_ALPHABET = bytes.fromhex("4c 8b d1 49 89 ca b8 00 0f 05 c3 e9 80 38 3c 3d ff 25")
WINDOW_TOKENS = [bytes([b]) for b in WINDOW_ALPHABET] + [bytes.fromhex(t) for t in (
    "4c 8b d1", "49 89 ca", "4c 8b d1 b8 18 00 00 00", "b8 50 00 00 00", "0f 05", "0f 05 c3", "e9 00 00 00 00",
    "ff 25 00 00 00 00", "80 38 4c", "80 38 8b", "80 38 d1", "80 38 b8", "3c 4c", "3c e9", "3d 4c 8b d1 b8",
    "0f b6 40 04", "0f b6 50 05", "8b 05 00 00 00 00")]


def window_corpus(seed):
    rng = random.Random(seed)
    return [b"".join(rng.choice(WINDOW_TOKENS) for _ in range(rng.randrange(0, 80))) for _ in range(60)]


@pytest.mark.parametrize("window", [1, 2, 3, 5, 64])
def test_windowed_search_finds_what_one_search_finds(monkeypatch, window):
    buffers = window_corpus(0x5EED0100 + window)
    expected = [S.detect_stubs(data) for data in buffers]  # each buffer fits in one default window
    assert {s.kind for found in expected for s in found} >= {"dynamic", "hells_gate"}
    monkeypatch.setattr(S, "SEARCH_WINDOW", window)
    for data, found in zip(buffers, expected):
        assert S.detect_stubs(data) == found, data.hex()


class _RecordingRegex:
    """Stands in for a compiled pattern and records how many bytes each search may examine."""

    def __init__(self, real):
        self.real = real
        self.spans = []

    def finditer(self, data, pos=0, endpos=None):
        end = len(data) if endpos is None else min(endpos, len(data))
        self.spans.append(end - pos)
        return self.real.finditer(data, pos, end)


def test_every_regex_search_covers_one_window_and_the_reach(monkeypatch):
    data = bytes(100 * 1024) + x64_stub_win10(0x18) + bytes(50 * 1024) + BYTE_COMPARE_RESOLVER + bytes(50 * 1024)
    expected = S.detect_stubs(data)
    assert [s.kind for s in expected] == ["direct", "hells_gate"]
    monkeypatch.setattr(S, "SEARCH_WINDOW", 4096)
    recorders = {}
    for name, reach in (("_PROLOGUE_RE", 3), ("_CMP_RM8_IMM8", 2), ("_CMP_AL_IMM8", 2)):
        recorders[name] = (_RecordingRegex(getattr(S, name)), reach)
        monkeypatch.setattr(S, name, recorders[name][0])
    assert S.detect_stubs(data) == expected
    for name, (recorder, reach) in recorders.items():
        assert max(recorder.spans) <= 4096 + reach - 1, name
        assert len(recorder.spans) >= len(data) // 4096, name


def test_xp_rtm_call_edx_through_shared_user_data_is_native_sysenter():
    # Regression: 'mov edx, 7FFE0300h; call edx' (native XP RTM/SP1 ntdll) was classified as WoW64,
    # because 'call edx' was tested before the SharedUserData!SystemCall immediate.
    stub = S.match_stub_at(bytes.fromhex("b825000000ba0003fe7fffd2c20c00"), 0, "x86")
    assert stub is not None and (stub.kind, stub.ssn) == ("sysenter", 0x25)
    assert "SharedUserData!SystemCall" in stub.detail
    sp2 = S.match_stub_at(bytes.fromhex("b825000000ba0003fe7fff12c20c00"), 0, "x86")
    assert sp2 is not None and sp2.kind == "sysenter"
    wow = S.match_stub_at(bytes.fromhex("b825000000ba3012406bffd2c20800"), 0, "x86")
    assert wow is not None and wow.kind == "wow64"  # any other call edx target stays WoW64
    assert S.match_stub_at(bytes.fromhex("b825000000ba0003fe7f90c3"), 0, "x86") is None


class _CountingPattern:
    """Stands in for stubs._EXTRACT_CANDIDATE and counts the matches handed out."""

    def __init__(self, pattern):
        self.pattern = pattern
        self.matches = 0

    def finditer(self, *args):
        for m in self.pattern.finditer(*args):
            self.matches += 1
            yield m


def test_hells_gate_evidence_is_not_rescanned_per_candidate(monkeypatch):
    # Regression: every unreported resolver candidate re-decoded its whole 224-byte window, so crafted
    # bytes cost O(candidates x window) with no cancellation point (about 10 s per 1 MiB region).
    data = (b"\x3c\x4c\x3c\x8b\x3c\xd1\x3c\xb8\x80\x80\x80\x80" * 4000)
    total = sum(1 for _ in S._EXTRACT_CANDIDATE.finditer(data))
    counter = _CountingPattern(S._EXTRACT_CANDIDATE)
    monkeypatch.setattr(S, "_EXTRACT_CANDIDATE", counter)
    assert [s for s in S.detect_stubs(data, "x64") if s.kind == S.KIND_HELLS_GATE] == []
    assert counter.matches <= total + 16


def test_hells_gate_evidence_index_matches_the_window_scan():
    # The forward index must answer exactly like _ssn_extraction_evidence on each window.
    rng = random.Random(0x5EED)
    alphabet = bytes((0x0F, 0xB6, 0xB7, 0x8A, 0x66, 0x41, 0x8B, 0x80, 0x78, 0x7A, 0x46, 0x44, 0x45, 0x06, 0x07,
                      0x00, 0x04, 0x05, 0x4C, 0xD1, 0xB8, 0x3C, 0x90))
    for _ in range(300):
        data = bytes(rng.choice(alphabet) for _ in range(rng.randrange(1, 400)))
        index = S._ExtractionEvidence(data)
        lo = 0
        while lo < len(data):
            hi = min(len(data), lo + rng.randrange(0, 40))
            assert index(lo, hi) == S._ssn_extraction_evidence(data, lo, hi), (data.hex(), lo, hi)
            lo += rng.randrange(0, 30) if rng.random() < 0.8 else rng.randrange(30, 200)
    assert S._ExtractionEvidence(b"")(0, 0) is False


# --------------------------------------------------------------------------- shapes added after 1.0.5

HOME_RESTORE = bytes.fromhex("48 8b 4c 24 08 48 8b 54 24 10 4c 8b 44 24 18 4c 8b 4c 24 20")


@pytest.mark.parametrize("jump, detail", [("41 ff e3", "jmp r11"), ("41 ff e7", "jmp r15"), ("ff e0", "jmp rax")])
def test_syswhispers3_jumper_is_dynamic(jump, detail):
    code = PAD + HOME_RESTORE + bytes.fromhex("4c 8b d1") + bytes.fromhex(jump) + b"\xc3"
    stub = only(S.detect_stubs(code))
    assert (stub.kind, stub.ssn, stub.offset, stub.score) == ("dynamic", S.SSN_UNKNOWN, 8, 0.6)
    assert stub.instruction_bytes == code[8:-1] and stub.detail.endswith(detail)
    assert "restored from the home space" in stub.detail


@pytest.mark.parametrize("code", [
    HOME_RESTORE[5:] + bytes.fromhex("4c 8b d1 41 ff e3"),  # only three registers restored
    HOME_RESTORE[:-1] + b"\x28" + bytes.fromhex("4c 8b d1 41 ff e3"),  # mov r9, [rsp+28h]
    HOME_RESTORE + bytes.fromhex("90 4c 8b d1 41 ff e3"),  # not immediately before mov r10, rcx
    HOME_RESTORE + bytes.fromhex("4c 8b d1 eb 02 cc cc c3"),  # a short jump that is not to a gadget
])
def test_jumper_lookalikes_are_rejected(code):
    assert S.detect_stubs(code) == []


def test_jmp_rel8_counts_only_onto_a_syscall_ret_gadget():
    stub = only(S.detect_stubs(STUB_HEAD + bytes.fromhex("eb 02 cc cc 0f 05 c3"), find_resolvers=False))
    assert (stub.kind, stub.ssn, stub.score) == ("indirect", 0x18, 0.9)
    assert stub.detail == "jmp rel8 to a syscall;ret gadget at offset 0xc"
    assert stub.instruction_bytes == STUB_HEAD + b"\xeb\x02"
    backwards = bytes.fromhex("0f 05 c3") + STUB_HEAD + bytes.fromhex("eb f3")
    assert only(S.detect_stubs(backwards)).detail.endswith("gadget at offset 0x0")
    for tail in ("eb 02 cc cc 0f 05 90", "eb 7f", "eb 80", "eb"):  # not a gadget, outside, truncated
        assert S.detect_stubs(STUB_HEAD + bytes.fromhex(tail)) == [], tail
    # Ordinary code: a register load and a short jump to an epilogue (seen in System32 DLLs).
    assert S.detect_stubs(bytes.fromhex("8b c1 4c 8b d1 eb 06 cc cc cc cc cc cc 48 83 c4 28 c3")) == []


@pytest.mark.parametrize("tail, detail", [
    ("ff 20", "jmp qword ptr [rax]"),
    ("41 ff 23", "jmp qword ptr [r11]"),
    ("ff 63 08", "jmp qword ptr [rbx+0x8]"),
    ("41 ff a3 00 01 00 00", "jmp qword ptr [r11+0x100]"),
    ("ff 63 f8", "jmp qword ptr [rbx-0x8]"),
    ("ff 24 24", "jmp qword ptr [memory operand]"),
    ("ff 64 24 08", "jmp qword ptr [memory operand]"),
])
def test_jmp_through_memory(tail, detail):
    stub = only(S.detect_stubs(STUB_HEAD + bytes.fromhex(tail)))
    assert (stub.kind, stub.ssn, stub.score, stub.detail) == ("indirect", 0x18, 0.8, detail)
    assert stub.instruction_bytes == STUB_HEAD + bytes.fromhex(tail)


@pytest.mark.parametrize("tail", [
    "ff 10",  # call qword ptr [rax]
    "ff 30",  # push qword ptr [rax]
    "41 ff 13",  # call qword ptr [r11]
    "ff 63",  # truncated displacement
    "41 ff",  # truncated ModRM
    "41 ff 25 00 00 00 00",  # REX.B with a RIP-relative operand is not decoded
])
def test_jmp_memory_lookalikes_are_rejected(tail):
    assert S.detect_stubs(STUB_HEAD + bytes.fromhex(tail)) == []


@pytest.mark.parametrize("code, offset", [
    ("4c 8b d1 48 c7 c0 18 00 00 00 0f 05 c3", 0),
    ("48 c7 c0 18 00 00 00 4c 8b d1 0f 05 c3", 0),
    ("cc cc 48 c7 c0 18 00 00 00 49 89 ca 0f 05", 2),
])
def test_mov_rax_imm32_loads_the_ssn(code, offset):
    stub = only(S.detect_stubs(bytes.fromhex(code)))
    assert (stub.offset, stub.ssn, stub.kind, stub.score) == (offset, 0x18, "direct", 0.9)


@pytest.mark.parametrize("code", [
    "4c 8b d1 48 c7 c0 18 00 01 00 0f 05",  # upper 16 bits set
    "4c 8b d1 48 c7 c0 18 00 00 80 0f 05",  # negative (sign-extended)
    "4c 8b d1 48 c7 c1 18 00 00 00 0f 05",  # mov rcx, imm32
    "4c 8b d1 48 c7 c0 18 00 00",  # truncated
])
def test_mov_rax_imm32_lookalikes(code):
    assert [s for s in S.detect_stubs(bytes.fromhex(code)) if s.ssn_known] == []


def test_match_stub_at_mov_rax_imm32_before_the_prologue():
    data = bytes.fromhex("48 c7 c0 18 00 00 00 4c 8b d1 0f 05 c3")
    assert S.match_stub_at(data, 0).ssn == 0x18
    assert not S.match_stub_at(data, 7).ssn_known  # as for "mov eax, SSN" first: the immediate is not seen
    assert S.match_stub_at(bytes.fromhex("48 c7 c0 18 00 00 00 90 0f 05"), 0) is None


@pytest.mark.parametrize("moves, count", [
    ("48 8b f2", 1),  # mov rsi, rdx
    ("8b f2 4c 8b c9", 2),  # mov esi, edx; mov r9, rcx
    ("48 89 54 24 10 4c 8b 44 24 28 48 89 d6", 3),  # mov [rsp+10h], rdx; mov r8, [rsp+28h]; mov rsi, rdx
    ("48 8b 0c 24", 1),  # mov rcx, [rsp]
])
def test_argument_moves_before_syscall(moves, count):
    code = bytes.fromhex("b8 18 00 00 00 4c 8b d1") + bytes.fromhex(moves) + bytes.fromhex("0f 05 c3")
    stub = only(S.detect_stubs(code))
    assert (stub.offset, stub.ssn, stub.kind, stub.score) == (0, 0x18, "direct", 0.85)
    assert stub.detail == f"syscall after {count} argument move(s)"
    assert stub.instruction_bytes == code[:-1]
    after = only(S.detect_stubs(STUB_HEAD + bytes.fromhex(moves) + bytes.fromhex("cd 2e")))
    assert (after.score, after.detail) == (0.85, f"int 2Eh after {count} argument move(s)")


@pytest.mark.parametrize("moves", [
    "48 8b f2 48 8b f2 48 8b f2 48 8b f2",  # four moves
    "8b c2",  # mov eax, edx (overwrites the SSN)
    "48 89 d0",  # mov rax, rdx
    "4c 8b d2",  # mov r10, rdx
    "4d 89 c2",  # mov r10, r8
    "48 8b e0",  # mov rsp, rax
    "48 8b 48 08",  # mov rcx, [rax+8]: not the stack
    "4a 8b 0c 24",  # REX.X set
    "48 8b 0c 04",  # [rsp+rax]: an index
    "48 8b 0c 25 00 00 00 00",  # absolute address
    "48 8b",  # truncated
    "66 8b f2",  # operand-size prefix
])
def test_argument_move_lookalikes(moves):
    code = STUB_HEAD + bytes.fromhex(moves) + bytes.fromhex("0f 05 c3")
    assert [s for s in S.detect_stubs(code) if s.ssn_known] == []


def test_argument_moves_are_not_accepted_before_a_jump():
    assert S.detect_stubs(STUB_HEAD + bytes.fromhex("48 8b f2 41 ff e3")) == []


ZW_EXPORT_READS = bytes.fromhex("48 63 41 3c 8b 84 08 88 00 00 00")  # movsxd rax, [rcx+3Ch]; mov eax, [rax+rcx+88h]


@pytest.mark.parametrize("compare", [
    "66 81 38 5a 77",  # cmp word ptr [rax], 775Ah
    "66 41 81 38 5a 77",  # cmp word ptr [r8], 775Ah
    "66 81 7c 24 08 5a 77",  # cmp word ptr [rsp+8], 775Ah
    "66 81 f9 5a 77",  # cmp cx, 775Ah
    "66 3d 5a 77",  # cmp ax, 775Ah
    "3d 5a 77 00 00",  # cmp eax, 775Ah (after movzx)
])
def test_sorted_zw_resolver(compare):
    code = PAD + ZW_EXPORT_READS + bytes.fromhex("90 0f b7 02") + bytes.fromhex(compare) + bytes.fromhex("75 10 c3")
    stub = only(S.detect_stubs(code))
    start = len(PAD) + len(ZW_EXPORT_READS) + 4
    assert (stub.kind, stub.ssn, stub.offset, stub.score) == ("hells_gate", S.SSN_UNKNOWN, start, 0.75)
    assert stub.instruction_bytes == bytes.fromhex(compare)
    assert stub.detail.startswith("sorted-Zw SSN resolver: compares export names with 'Zw'")


@pytest.mark.parametrize("reads", ["8b 41 3c", "8b 84 08 88 00 00 00", "48 63 48 3c"])
def test_one_export_directory_read_is_enough(reads):
    code = bytes.fromhex(reads) + bytes.fromhex("66 81 3a 5a 77 c3")
    assert only(S.detect_stubs(code)).kind == "hells_gate"
    after = bytes.fromhex("66 81 3a 5a 77") + b"\x90" * 100 + bytes.fromhex(reads)
    assert only(S.detect_stubs(after)).kind == "hells_gate"


@pytest.mark.parametrize("code", [
    bytes.fromhex("66 81 3a 5a 77 c3"),  # no export-directory read
    ZW_EXPORT_READS + b"\x90" * 64 + bytes.fromhex("66 81 3a 5a 77"),  # read too far before
    bytes.fromhex("66 81 3a 5a 77") + b"\x90" * 160 + ZW_EXPORT_READS,  # read too far after
    ZW_EXPORT_READS + bytes.fromhex("66 81 02 5a 77"),  # add word ptr [rdx], 775Ah
    ZW_EXPORT_READS + bytes.fromhex("3d 5a 77 01 00"),  # cmp eax, 1775Ah
    ZW_EXPORT_READS + bytes.fromhex("81 3a 5a 77 00 00"),  # cmp dword ptr [rdx], 775Ah (no 66 prefix)
    ZW_EXPORT_READS + b"\x00ZwClose\x00ZwOpenFile\x00",  # export names as data
    ZW_EXPORT_READS + bytes.fromhex("8b 41 3d 66 81 3a 5b 77"),  # another word
    bytes.fromhex("8b 41 3c")[:2] + bytes.fromhex("66 81 3a 5a 77"),  # read cut short
    b"\x5a\x77" + ZW_EXPORT_READS,  # the word at the very start
])
def test_sorted_zw_lookalikes(code):
    assert [s for s in S.detect_stubs(code) if s.kind == "hells_gate"] == []


@pytest.mark.parametrize("reads", [
    "8b 44 24 3c",  # mov eax, [rsp+3Ch] (a stack slot, through a SIB byte)
    "8b 45 3c",  # mov eax, [rbp+3Ch]
    "8b 84 24 88 00 00 00",  # mov eax, [rsp+88h]
    "48 63 44 24 3c 8b 84 24 88 00 00 00",  # both from stack slots
])
def test_stack_slot_loads_are_not_export_directory_reads(reads):
    code = bytes.fromhex(reads) + bytes.fromhex("66 3d 5a 77 c3")
    assert [s for s in S.detect_stubs(code) if s.kind == "hells_gate"] == []


@pytest.mark.parametrize("reads", [
    "41 8b 44 24 3c",  # mov eax, [r12+3Ch]: REX.B turns the RSP encoding into R12
    "41 8b 45 3c",  # mov eax, [r13+3Ch]
])
def test_r12_and_r13_based_loads_still_count(reads):
    assert only(S.detect_stubs(bytes.fromhex(reads) + bytes.fromhex("66 3d 5a 77 c3"))).kind == "hells_gate"


@pytest.mark.parametrize("reads", [
    "8b 43 3c",  # a lone [rbx+3Ch] load, as of a structure field
    "8b 43 3c 8b 8a 88 00 00 00",  # [rbx+3Ch], then [rdx+88h]: no register in common
    "8b 84 08 88 00 00 00 48 63 41 3c",  # the [reg+88h] load before the [reg+3Ch] one
])
def test_uncorrelated_export_reads_score_lower_and_claim_less(reads):
    stub = only(S.detect_stubs(bytes.fromhex(reads) + bytes.fromhex("66 3d 5a 77 c3")))
    assert (stub.kind, stub.score) == ("hells_gate", 0.6)
    assert "reads the export directory" not in stub.detail
    assert stub.detail.endswith("loads [reg+3Ch] or [reg+88h] (possibly the PE header)")


@pytest.mark.parametrize("reads", [
    "48 63 41 3c 8b 84 08 88 00 00 00",  # movsxd rax, [rcx+3Ch]; mov eax, [rax+rcx+88h]
    "8b 43 3c 48 03 c3 8b 80 88 00 00 00",  # mov eax, [rbx+3Ch]; add rax, rbx; mov eax, [rax+88h]
    "8b 43 3c 48 01 c3 8b 8b 88 00 00 00",  # mov eax, [rbx+3Ch]; add rbx, rax; mov ecx, [rbx+88h]
    "4d 63 48 3c 47 8b 94 08 88 00 00 00",  # movsxd r9, [r8+3Ch]; mov r10d, [r8+r9+88h]
])
def test_chained_export_reads_score_as_before(reads):
    stub = only(S.detect_stubs(bytes.fromhex(reads) + bytes.fromhex("66 3d 5a 77 c3")))
    assert (stub.kind, stub.score) == ("hells_gate", 0.75)
    assert stub.detail.endswith("reads the export directory ([reg+3Ch] / [reg+88h])")


def test_export_read_decoder_registers():
    assert S._export_read(bytes.fromhex("48 63 41 3c"), 1) == (1, 4, 0x3C, 0, 1, None)
    assert S._export_read(bytes.fromhex("47 8b 94 08 88 00 00 00"), 1) == (1, 8, 0x88, 10, 8, 9)
    assert S._export_read(bytes.fromhex("42 8b 44 24 3c"), 1) is None  # [rsp+r12+3Ch]: still an RSP base
    assert S._export_read(bytes.fromhex("8b 44 20 3c"), 0) == (0, 4, 0x3C, 0, 0, None)  # SIB without index


def test_sorted_zw_compare_inside_a_stub_or_near_a_resolver_is_not_reported_twice():
    resolver = bytes.fromhex("81 38 4c 8b d1 b8 75 10") + SSN_EXTRACT
    both = resolver + ZW_EXPORT_READS + bytes.fromhex("66 81 3a 5a 77")
    assert [s.detail.split(":")[0] for s in S.detect_stubs(both)] == ["Hell's Gate-style SSN resolver"]
    assert S.detect_stubs(both, find_resolvers=False) == []
    assert S.detect_stubs(ZW_EXPORT_READS + bytes.fromhex("66 3d 5a 77"), "x86") == []


def test_sorted_zw_candidates_count_toward_the_resolver_cap(monkeypatch):
    monkeypatch.setattr(S, "MAX_RESOLVER_CANDIDATES", 3)
    S.detect_stubs(bytes.fromhex("66 3d 5a 77") * 3)
    with pytest.raises(ParseError, match="resolver candidates"):
        S.detect_stubs(bytes.fromhex("66 3d 5a 77") * 4)


def test_sorted_zw_resolvers_are_capped_by_max_stubs(monkeypatch):
    monkeypatch.setattr(S, "MAX_STUBS", 1)
    code = (ZW_EXPORT_READS + bytes.fromhex("66 3d 5a 77") + b"\x90" * 200) * 3
    with pytest.raises(ParseError, match="resolver sites"):
        S.detect_stubs(code)


def test_export_read_index_matches_a_window_scan():
    rng = random.Random(0x5EED0200)
    alphabet = bytes((0x8B, 0x63, 0x48, 0x41, 0x84, 0x08, 0x88, 0x00, 0x3C, 0x40, 0x7F, 0x80, 0xBF, 0x44, 0x24, 0x90))

    def brute(data, lo, hi):
        for p in range(lo, hi):
            if data[p] in (0x8B, 0x63) and p + 1 < len(data) and 0x40 <= data[p + 1] <= 0xBF:
                end = S._is_export_read(data, S._EXPORT_READ_CANDIDATE.match(data, p))
                if end is not None and end <= hi:
                    return True
        return False

    for _ in range(300):
        data = bytes(rng.choice(alphabet) for _ in range(rng.randrange(1, 300)))
        index = S._ExportReadEvidence(data)
        lo = 0
        while lo < len(data):
            hi = min(len(data), lo + rng.randrange(0, 40))
            assert index(lo, hi) == brute(data, lo, hi), (data.hex(), lo, hi)
            lo += rng.randrange(0, 30) if rng.random() < 0.8 else rng.randrange(30, 200)
    assert S._ExportReadEvidence(b"")(0, 0) is False


def test_zw_compare_decoder_edges():
    assert S._zw_compare(b"\x5a\x77", 0) is None
    assert S._zw_compare(b"\x3d\x5a\x77\x00", 1) is None  # cmp eax, imm32 truncated
    assert S._zw_compare(b"\x81\x38\x5a\x77", 2) is None  # no room for the 66 prefix
    assert S._zw_compare(bytes.fromhex("90 81 38 5a 77"), 3) is None


# --------------------------------------------------------------------------- transfer sites


def test_find_transfer_sites_x64():
    far = PAD * 8
    data = PAD + DIRECT_STUB_X64 + far + b"\x0f\x05" + PAD + b"\xcd\x2e" + b"\x0f\x34"
    stubs = S.detect_stubs(data)
    gadget, int2e = 32 + len(far), 32 + len(far) + 10
    assert S.find_transfer_sites(data, "x64") == ([26, 29, gadget, int2e], False)
    # The stub's own syscall and its trailing int 2Eh path lie inside its window.
    assert S.find_transfer_sites(data, "x64", stubs=stubs) == ([gadget, int2e], False)
    assert S.find_transfer_sites(data, "x64", stubs=stubs, limit=1) == ([gadget], True)
    assert S.find_transfer_sites(data, "x64", stubs=stubs, limit=0) == ([], True)
    assert S.find_transfer_sites(b"", "x64") == ([], False)


def test_a_resolver_finding_explains_no_transfer_site():
    # Regression: a hells_gate finding holds no syscall, so a syscall right after it is still unexplained.
    data = ZW_EXPORT_READS + bytes.fromhex("66 3d 5a 77 90 0f 05 c3 cd 2e")
    stubs = S.detect_stubs(data)
    assert [s.kind for s in stubs] == ["hells_gate"]
    syscall = len(ZW_EXPORT_READS) + 5
    assert S.find_transfer_sites(data, "x64", stubs=stubs) == ([syscall, syscall + 3], False)
    resolved = scan_syscalls(data, "x64", SsnDatabase())
    assert S.find_transfer_sites(data, "x64", stubs=resolved) == ([syscall, syscall + 3], False)
    # objects without a kind still explain the window after their offset
    assert S.find_transfer_sites(data, "x64", stubs=[types.SimpleNamespace(offset=0)]) == ([], False)


def test_find_transfer_sites_x86_and_arguments():
    data = b"\x90\x0f\x34\x90\xcd\x2e\x0f\x05"
    assert S.find_transfer_sites(data, "i386") == ([1, 4], False)
    assert S.find_transfer_sites(bytearray(data), "x86") == ([1, 4], False)
    for bad in (-1, 1.5, None):
        with pytest.raises(ValueError):
            S.find_transfer_sites(data, "x64", limit=bad)
    with pytest.raises(ValueError):
        S.find_transfer_sites(data, "arm64")


def test_find_transfer_sites_searches_in_windows(monkeypatch):
    data = b"\x90" * 10 + b"\x0f\x05" + b"\x90" * 3 + b"\x0f\x05\x0f\x05"
    expected = S.find_transfer_sites(data)
    monkeypatch.setattr(S, "SEARCH_WINDOW", 3)
    assert S.find_transfer_sites(data) == expected == ([10, 15, 17], False)


def test_merge_windows():
    assert S.merge_windows([(5, 10), (0, 3), (3, 4), (9, 12), (20, 20), (30, 25)]) == [(0, 4), (5, 12)]
    assert S.merge_windows([]) == []


def test_find_transfer_sites_matches_the_bytes_literally():
    # Regression: 2E is "." in a regular expression, so "CD 2E" unescaped matched CD followed by any byte.
    assert S.find_transfer_sites(b"\xcd\x4c\xcd\x2e\x0f\x34", "x64") == ([2], False)
    assert S.find_transfer_sites(b"\xcd\x4c\x0f\x05\x0f\x34", "x86") == ([4], False)
