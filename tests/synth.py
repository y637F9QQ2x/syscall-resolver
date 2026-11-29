"""Synthetic test data: syscall stub byte sequences and a small PE writer (tests only)."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

KUSD_TEST = bytes.fromhex("f6 04 25 08 03 fe 7f 01")  # test byte ptr [7FFE0308h], 1
TEXT_RVA = 0x1000
FILE_ALIGN = 0x200
SECTION_ALIGN = 0x1000


def u32(value: int) -> bytes:
    return (value & 0xFFFFFFFF).to_bytes(4, "little")


def x64_stub_win10(ssn: int) -> bytes:
    """32-byte stub exactly as in Windows 10/11 x64 ntdll.dll / win32u.dll."""
    return (b"\x4c\x8b\xd1\xb8" + u32(ssn) + KUSD_TEST + b"\x75\x03\x0f\x05\xc3\xcd\x2e\xc3"
            + b"\x0f\x1f\x84\x00\x00\x00\x00\x00")


def x64_stub_win7(ssn: int) -> bytes:
    """16-byte Windows 7-style stub: mov r10, rcx; mov eax, SSN; syscall; ret; nop."""
    return b"\x4c\x8b\xd1\xb8" + u32(ssn) + b"\x0f\x05\xc3" + b"\x0f\x1f\x44\x00\x00"


def wow64_stub(ssn: int, high: int = 0, target: int = 0x4B33A220, ret: int = 8) -> bytes:
    """16-byte Windows 10/11 WoW64 ntdll stub: mov eax, imm; mov edx, imm; call edx; ret n; nop."""
    return b"\xb8" + u32(ssn | (high << 16)) + b"\xba" + u32(target) + b"\xff\xd2\xc2" + ret.to_bytes(2, "little") + b"\x90"


def x86_native_stub(ssn: int, ret: int = 8) -> bytes:
    """Windows 10 32-bit native stub: mov eax, SSN; call +3; ret n; mov edx, esp; sysenter; ret."""
    return b"\xb8" + u32(ssn) + b"\xe8\x03\x00\x00\x00\xc2" + ret.to_bytes(2, "little") + b"\x8b\xd4\x0f\x34\xc3"


def x86_int2e_stub(ssn: int, ret: int = 8) -> bytes:
    """Windows 2000-style stub: mov eax, SSN; lea edx, [esp+4]; int 2Eh; ret n."""
    return b"\xb8" + u32(ssn) + b"\x8d\x54\x24\x04\xcd\x2e\xc2" + ret.to_bytes(2, "little")


def jmp_stub(rel32: int, pad: int = 11) -> bytes:
    """x64 ntdll NtQuerySystemTime: a jmp to RtlQuerySystemTime instead of a system call."""
    return b"\xe9" + u32(rel32) + b"\x66" * 3 + b"\x0f\x1f\x84\x00\x00\x00\x00\x00"[: max(0, pad - 3)]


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
