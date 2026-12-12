"""Synthetic test data: syscall stub byte sequences, SSN tables and a small PE writer (tests only).

Nothing here is copied from a Windows file or any other program.  Every stub is
assembled below from named x86/x64 instruction encodings as documented in the
Intel 64 and IA-32 Architectures Software Developer's Manual (Volume 2), in the
instruction order that public write-ups describe for Windows system-call stubs.
SSN tables are made up for the tests: build ids use the invented build number
65000, and names other than a few well-known ``Nt*`` API names are invented.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

TEXT_RVA = 0x1000
FILE_ALIGN = 0x200
SECTION_ALIGN = 0x1000


def u32(value: int) -> bytes:
    return (value & 0xFFFFFFFF).to_bytes(4, "little")


def u16(value: int) -> bytes:
    return (value & 0xFFFF).to_bytes(2, "little")


# --------------------------------------------------------------------------- instruction encodings (Intel SDM)

MOV_R10_RCX = b"\x4c\x8b\xd1"  # REX.W+R 8B /r, ModRM 11 010 001: mov r10, rcx
SYSCALL = b"\x0f\x05"
SYSENTER = b"\x0f\x34"
INT_2E = b"\xcd\x2e"
RET = b"\xc3"
NOP = b"\x90"
NOP5 = b"\x0f\x1f\x44\x00\x00"  # nop dword ptr [rax+rax*1+0]
NOP8 = b"\x0f\x1f\x84\x00\x00\x00\x00\x00"  # nop dword ptr [rax+rax*1+0] with a disp32
CALL_EDX = b"\xff\xd2"  # FF /2, ModRM 11 010 010
MOV_EDX_ESP = b"\x8b\xd4"  # 8B /r, ModRM 11 010 100
LEA_EDX_ESP4 = b"\x8d\x54\x24\x04"  # 8D /r, ModRM 01 010 100, SIB 00 100 100, disp8 4
POP_EDX = b"\x5a"  # 58+rd


def mov_eax(imm: int) -> bytes:
    return b"\xb8" + u32(imm)  # B8+rd id


def mov_edx(imm: int) -> bytes:
    return b"\xba" + u32(imm)  # B8+rd id with rd = 2


def jne8(displacement: int) -> bytes:
    return b"\x75" + bytes([displacement & 0xFF])  # 75 cb


def jmp32(displacement: int) -> bytes:
    return b"\xe9" + u32(displacement)  # E9 cd


def call32(displacement: int) -> bytes:
    return b"\xe8" + u32(displacement)  # E8 cd


def ret_n(count: int) -> bytes:
    return b"\xc2" + u16(count)  # C2 iw


#: test byte ptr [7FFE0308h], 1: F6 /0 ib, ModRM 00 000 100 + SIB 00 100 101 (absolute disp32)
KUSD_TEST = b"\xf6\x04\x25" + u32(0x7FFE0308) + b"\x01"
#: call dword ptr fs:[0C0h]: segment prefix 64, FF /2, ModRM 00 010 101 (disp32)
CALL_FS_C0 = b"\x64\xff\x15" + u32(0xC0)


# --------------------------------------------------------------------------- stubs


def x64_stub_win10(ssn: int) -> bytes:
    """32-byte x64 stub in the layout that Windows 10/11 ntdll.dll and win32u.dll use.

    mov r10, rcx; mov eax, SSN; test byte ptr [7FFE0308h], 1; jne +3; syscall; ret;
    int 2Eh; ret; 8-byte nop.
    """
    return MOV_R10_RCX + mov_eax(ssn) + KUSD_TEST + jne8(3) + SYSCALL + RET + INT_2E + RET + NOP8


def x64_stub_win7(ssn: int) -> bytes:
    """16-byte Windows 7-style stub: mov r10, rcx; mov eax, SSN; syscall; ret; 5-byte nop."""
    return MOV_R10_RCX + mov_eax(ssn) + SYSCALL + RET + NOP5


def wow64_stub(ssn: int, high: int = 0, target: int = 0x6B401230, ret: int = 8) -> bytes:
    """16-byte WoW64 stub layout: mov eax, imm; mov edx, imm; call edx; ret n; nop.

    ``high`` fills the upper 16 bits of the immediate (WoW64 keeps other data there); ``target``
    is a made-up address of the WoW64 transition code.
    """
    return mov_eax(ssn | (high << 16)) + mov_edx(target) + CALL_EDX + ret_n(ret) + NOP


def wow64_fs_stub(ssn: int, marker: int = 0x4B, ret: int = 0x14) -> bytes:
    """WoW64 stub layout that checks its own bytes before ``call dword ptr fs:[0C0h]``.

    mov eax, SSN; call $+5; pop edx; cmp byte ptr [edx+14h], marker; jne +14; call fs:[0C0h]; ret n.
    """
    check = b"\x80\x7a\x14" + bytes([marker])  # 80 /7 ib, ModRM 01 111 010, disp8 14h
    return mov_eax(ssn) + call32(0) + POP_EDX + check + jne8(14) + CALL_FS_C0 + ret_n(ret)


def x86_native_stub(ssn: int, ret: int = 8) -> bytes:
    """32-bit native stub layout: mov eax, SSN; call +3; ret n; mov edx, esp; sysenter; ret."""
    return mov_eax(ssn) + call32(3) + ret_n(ret) + MOV_EDX_ESP + SYSENTER + RET


def x86_int2e_stub(ssn: int, ret: int = 8) -> bytes:
    """Older 32-bit stub layout: mov eax, SSN; lea edx, [esp+4]; int 2Eh; ret n."""
    return mov_eax(ssn) + LEA_EDX_ESP4 + INT_2E + ret_n(ret)


def jmp_stub(rel32: int, pad: int = 11) -> bytes:
    """An export that jumps elsewhere instead of making a system call (as x64 NtQuerySystemTime does)."""
    return jmp32(rel32) + b"\x66" * 3 + NOP8[: max(0, pad - 3)]


#: Written for the tests: a resolver that checks a stub's first four bytes one by one, then reads its SSN.
BYTE_COMPARE_RESOLVER = bytes.fromhex(
    "80 3a 4c 75 17"  # cmp byte ptr [rdx], 4Ch; jne fail
    "80 7a 01 8b 75 11"  # cmp byte ptr [rdx+1], 8Bh; jne fail
    "80 7a 02 d1 75 0b"  # cmp byte ptr [rdx+2], 0D1h; jne fail
    "80 7a 03 b8 75 05"  # cmp byte ptr [rdx+3], 0B8h; jne fail
    "0f b7 42 04 c3"  # movzx eax, word ptr [rdx+4]; ret
    "83 c8 ff c3")  # fail: or eax, -1; ret
#: Ordinary code that starts like a stub: shl rdx, 4; mov r10, rcx; mov eax, 1; test byte ptr [rdx+10h], 8; je +22h
ORDINARY_CODE_NOT_A_STUB = bytes.fromhex("48 c1 e2 04 4c 8b d1 b8 01 00 00 00 f6 42 10 08 74 22")


# --------------------------------------------------------------------------- SSN tables

LAB_OLD, LAB_NEW = "10.0.65000.1-x64", "10.0.65000.2-x64"
#: An SSN that the two synthetic builds give different names (as monthly Windows updates can).
RENUMBERED_SSN = 0x115B
OLD_NAME, NEW_NAME = "NtLabRenumberedService", "NtLabInsertedService"


def lab_database():
    """A small synthetic SSN database with two x64 builds, ``LAB_OLD`` and ``LAB_NEW``.

    Both map SSN 0x18 to ``NtAllocateVirtualMemory`` and 0x50 to ``NtProtectVirtualMemory``;
    :data:`RENUMBERED_SSN` has a different, invented name in each build.
    """
    from syscall_resolver.core.ssn_table import SsnDatabase

    db = SsnDatabase()
    common = {0x18: "NtAllocateVirtualMemory", 0x50: "NtProtectVirtualMemory"}
    db.add_table(LAB_OLD, {**common, RENUMBERED_SSN: OLD_NAME}, source="lab")
    db.add_table(LAB_NEW, {**common, RENUMBERED_SSN: NEW_NAME}, source="lab")
    return db


@dataclass
class Export:
    name: str
    code: Optional[bytes] = None
    alias_of: Optional[str] = None
    forwarder: Optional[str] = None
    rva: Optional[int] = None


@dataclass
class SynthPE:
    data: bytes
    rvas: Dict[str, int]
    text_rva: int
    text_offset: int
    text_size: int
    export_dir_rva: int
    export_dir_offset: int
    export_dir_size: int
    image_base: int
    sections: List[Tuple[str, int, int, int, int]] = field(default_factory=list)
    field_offsets: Dict[str, int] = field(default_factory=dict)

    def offset_of(self, rva: int) -> int:
        for _name, va, vsize, raw, rsize in self.sections:
            if va <= rva < va + max(vsize, rsize):
                return raw + rva - va
        return rva


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def version_resource(version: Sequence[int]) -> bytes:
    """Fake resource data holding a VS_VERSIONINFO header and VS_FIXEDFILEINFO."""
    major, minor, build, revision = version
    fixed = struct.pack("<13I", 0xFEEF04BD, 0x00010000, (major << 16) | minor, (build << 16) | revision,
                        (major << 16) | minor, (build << 16) | revision, 0x3F, 0, 0x40004, 2, 0, 0, 0)
    key = "VS_VERSION_INFO\0".encode("utf-16-le")
    header = struct.pack("<HHH", 6 + len(key) + 2 + len(fixed), len(fixed), 0) + key + b"\x00\x00"
    return b"\x00" * 16 + header + fixed


def build_pe(exports: Sequence[Export], *, machine: int = 0x8664, pe32_plus: Optional[bool] = None,
             dll_name: Optional[str] = "ntdll.dll", ordinal_base: int = 1, timestamp: int = 0x5F5E1000,
             file_version: Optional[Sequence[int]] = None, code_prefix: bytes = b"", code_align: int = 32,
             unnamed: int = 0, mapped: bool = False, image_base: Optional[int] = None,
             export_directory: bool = True) -> SynthPE:
    """Write a small but well-formed PE: .text (code), .rdata (exports) and optionally .rsrc (version)."""
    if pe32_plus is None:
        pe32_plus = machine == 0x8664
    if image_base is None:
        image_base = 0x180000000 if pe32_plus else 0x10000000

    # .text
    text = bytearray(code_prefix)
    rvas: Dict[str, int] = {}
    for export in exports:
        if export.code is not None:
            while len(text) % code_align:
                text.append(0xCC)
            rvas[export.name] = TEXT_RVA + len(text)
            text += export.code
    text += b"\xcc" * 16
    for export in exports:
        if export.rva is not None:
            rvas[export.name] = export.rva
        elif export.alias_of is not None:
            rvas[export.name] = rvas[export.alias_of]
    rdata_rva = _align(TEXT_RVA + len(text), SECTION_ALIGN)

    # .rdata: export directory
    functions = list(exports)
    n_funcs = len(functions) + unnamed
    named = sorted(range(len(functions)), key=lambda i: functions[i].name.encode())
    names_blob = bytearray()
    name_offsets: Dict[int, int] = {}
    strings_start = 40 + 4 * n_funcs + 4 * len(named) + 2 * len(named)
    dll_name_offset = None
    if dll_name is not None:
        dll_name_offset = strings_start + len(names_blob)
        names_blob += dll_name.encode() + b"\x00"
    for i in named:
        name_offsets[i] = strings_start + len(names_blob)
        names_blob += functions[i].name.encode() + b"\x00"
    forwarder_offsets: Dict[int, int] = {}
    for i, export in enumerate(functions):
        if export.forwarder is not None:
            forwarder_offsets[i] = strings_start + len(names_blob)
            names_blob += export.forwarder.encode() + b"\x00"
    directory_size = strings_start + len(names_blob)
    address_table = b"".join(
        u32(rdata_rva + forwarder_offsets[i]) if i in forwarder_offsets else u32(rvas.get(e.name, TEXT_RVA))
        for i, e in enumerate(functions)) + u32(TEXT_RVA) * unnamed
    name_table = b"".join(u32(rdata_rva + name_offsets[i]) for i in named)
    ordinal_table = b"".join(struct.pack("<H", i) for i in named)
    directory = struct.pack("<IIHHIIIIIII", 0, timestamp, 0, 0,
                            rdata_rva + dll_name_offset if dll_name_offset is not None else 0,
                            ordinal_base, n_funcs, len(named), rdata_rva + 40, rdata_rva + 40 + 4 * n_funcs,
                            rdata_rva + 40 + 4 * n_funcs + 4 * len(named))
    rdata = directory + address_table + name_table + ordinal_table + bytes(names_blob)
    for i, export in enumerate(functions):
        if export.forwarder is not None:
            rvas[export.name] = rdata_rva + forwarder_offsets[i]

    sections = [(".text", TEXT_RVA, bytes(text), 0x60000020), (".rdata", rdata_rva, rdata, 0x40000040)]
    if file_version is not None:
        rsrc_rva = _align(rdata_rva + len(rdata), SECTION_ALIGN)
        sections.append((".rsrc", rsrc_rva, version_resource(file_version), 0x40000040))

    # headers
    e_lfanew = 0x80
    optional_size = 240 if pe32_plus else 224
    headers_size = _align(e_lfanew + 24 + optional_size + 40 * len(sections), FILE_ALIGN)
    layout = []
    raw = headers_size
    for name, va, blob, flags in sections:
        raw_size = _align(len(blob), FILE_ALIGN)
        layout.append((name, va, len(blob), raw, raw_size, blob, flags))
        raw += raw_size
    size_of_image = _align(layout[-1][1] + layout[-1][2], SECTION_ALIGN)

    dirs = [(0, 0)] * 16
    if export_directory:
        dirs[0] = (rdata_rva, directory_size)
    if file_version is not None:
        dirs[2] = (layout[2][1], layout[2][2])
    dos = bytearray(e_lfanew)
    dos[0:2] = b"MZ"
    dos[0x3C:0x40] = u32(e_lfanew)
    file_header = struct.pack("<HHIIIHH", machine, len(sections), timestamp, 0, 0, optional_size, 0x2022)
    if pe32_plus:
        optional = struct.pack("<HBBIIIII", 0x20B, 14, 0, len(text), 0, 0, 0, TEXT_RVA)
        optional += struct.pack("<Q", image_base)
    else:
        optional = struct.pack("<HBBIIIIII", 0x10B, 14, 0, len(text), 0, 0, 0, TEXT_RVA, 0)
        optional += struct.pack("<I", image_base)
    optional += struct.pack("<II", SECTION_ALIGN, FILE_ALIGN)
    optional += struct.pack("<HHHHHH", 10, 0, 10, 0, 10, 0)
    optional += struct.pack("<IIII", 0, size_of_image, headers_size, 0)
    optional += struct.pack("<HH", 3, 0x4160)
    optional += struct.pack("<QQQQ" if pe32_plus else "<IIII", 0x40000, 0x1000, 0x100000, 0x1000)
    optional += struct.pack("<II", 0, 16)
    optional += b"".join(struct.pack("<II", rva, size) for rva, size in dirs)
    assert len(optional) == optional_size
    section_table = b"".join(
        struct.pack("<8sIIIIIIHHI", name.encode(), vsize, va, raw_size, raw_offset, 0, 0, 0, 0, flags)
        for name, va, vsize, raw_offset, raw_size, _blob, flags in layout)
    header = bytes(dos) + b"PE\x00\x00" + file_header + optional + section_table
    image = bytearray(header.ljust(headers_size, b"\x00"))
    for _name, va, _vsize, raw_offset, raw_size, blob, _flags in layout:
        if mapped:
            if len(image) < va:
                image += b"\x00" * (va - len(image))
            image[va:va + len(blob)] = blob
        else:
            image += blob.ljust(raw_size, b"\x00")
    optional_at = e_lfanew + 24
    field_offsets = {
        "e_lfanew": 0x3C,
        "machine": e_lfanew + 4,
        "number_of_sections": e_lfanew + 6,
        "size_of_optional_header": e_lfanew + 20,
        "magic": optional_at,
        "size_of_headers": optional_at + 60,
        "number_of_rva_and_sizes": optional_at + (108 if pe32_plus else 92),
        "export_dir_rva": optional_at + (112 if pe32_plus else 96),
        "export_dir_size": optional_at + (116 if pe32_plus else 100),
        "section_table": optional_at + optional_size,
    }
    rdata_offset = layout[1][1] if mapped else layout[1][3]
    for label, rel in (("exp_name", 12), ("exp_base", 16), ("exp_nfuncs", 20), ("exp_nnames", 24),
                       ("exp_functions", 28), ("exp_names", 32), ("exp_ordinals", 36)):
        field_offsets[label] = rdata_offset + rel
    text_layout = layout[0]
    return SynthPE(
        data=bytes(image),
        rvas=rvas,
        text_rva=TEXT_RVA,
        text_offset=text_layout[1] if mapped else text_layout[3],
        text_size=len(text),
        export_dir_rva=rdata_rva,
        export_dir_offset=rdata_offset,
        export_dir_size=directory_size,
        image_base=image_base,
        sections=[(n, va, vs, va if mapped else ro, rs) for n, va, vs, ro, rs, _b, _f in layout],
        field_offsets=field_offsets,
    )


def ntdll_x64(ssns: Sequence[Tuple[int, str]], *, version: Optional[Sequence[int]] = (10, 0, 26100, 1),
              non_syscall_at: Optional[int] = None) -> SynthPE:
    """A synthetic x64 ntdll: one 32-byte stub per (ssn, "Name") exported as NtName and ZwName.

    ``non_syscall_at`` replaces the stub of that SSN by a jmp (like NtQuerySystemTime).
    """
    exports: List[Export] = []
    for ssn, name in ssns:
        code = jmp_stub(0x1000) + b"\xcc" * 16 if ssn == non_syscall_at else x64_stub_win10(ssn)
        exports.append(Export("Nt" + name, code=code))
        exports.append(Export("Zw" + name, alias_of="Nt" + name))
    exports.append(Export("RtlGetVersion", code=b"\x33\xc0\xc3"))
    exports.append(Export("NtdllDefWindowProc_W", code=b"\x48\x8b\xc4\xc3"))
    return build_pe(exports, machine=0x8664, file_version=version)


def mutate(rng, data: bytes, *, field_offsets: Sequence[int] = (), rounds: int = 0) -> bytes:
    """Seeded structural mutation: bit flips, byte sets, truncation, insertion, deletion, length inflation."""
    buf = bytearray(data)
    interesting = (0, 1, 0x7F, 0x80, 0xFF, 0x7FFF, 0xFFFF, 0x10000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
    for _ in range(rounds or rng.randint(1, 6)):
        op = rng.randrange(8)
        if op == 0 and buf:
            i = rng.randrange(len(buf))
            buf[i] ^= 1 << rng.randrange(8)
        elif op == 1 and buf:
            buf[rng.randrange(len(buf))] = rng.randrange(256)
        elif op == 2 and buf:
            del buf[rng.randrange(len(buf)):]
        elif op == 3:
            at = rng.randrange(len(buf) + 1)
            buf[at:at] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 16)))
        elif op == 4 and buf:
            at = rng.randrange(len(buf))
            del buf[at:at + rng.randint(1, 32)]
        elif op == 5 and len(buf) >= 4:
            at = rng.choice(list(field_offsets)) if field_offsets and rng.random() < 0.7 else rng.randrange(len(buf) - 3)
            if at + 4 <= len(buf):
                value = rng.choice(interesting) if rng.random() < 0.7 else rng.randrange(1 << 32)
                buf[at:at + 4] = u32(value)
        elif op == 6 and buf:
            at = rng.randrange(len(buf))
            chunk = buf[at:at + rng.randint(1, 64)]
            insert = rng.randrange(len(buf) + 1)
            buf[insert:insert] = chunk
        elif op == 7 and len(buf) >= 2:
            at = rng.choice(list(field_offsets)) if field_offsets and rng.random() < 0.7 else rng.randrange(len(buf) - 1)
            if at + 2 <= len(buf):
                buf[at:at + 2] = rng.choice((0, 1, 0xFF, 0xFFFF, 0x8000, rng.randrange(1 << 16))).to_bytes(2, "little")
    return bytes(buf)
