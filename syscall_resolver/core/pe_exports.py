"""Minimal, bounds-checked PE parser: headers, sections, exports and file version.

Only what the syscall resolver needs is parsed.  For every input the public
functions either return a result or raise :class:`~.errors.ParseError`.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, List, Optional, Tuple

from .errors import ParseError
from .reader import ByteReader, BytesLike, as_bytes

__all__ = [
    "MACHINE_AMD64",
    "MACHINE_I386",
    "MAX_EXPORTS",
    "MAX_EXPORT_NAME_CHARS",
    "MAX_NAME_LENGTH",
    "MAX_PE_BYTES",
    "MAX_SECTIONS",
    "MAX_VERSION_CANDIDATES",
    "ExportDirectory",
    "PEExport",
    "PEImage",
    "PESection",
    "find_file_version",
    "scan_file_version",
    "parse_export_directory",
    "parse_pe_exports",
    "parse_pe_image",
]

MAX_PE_BYTES = 256 * 1024 * 1024
MAX_SECTIONS = 96  # the Windows loader limit
MAX_EXPORTS = 0x10000  # ordinals are 16-bit
MAX_NAME_LENGTH = 4096
#: Characters decoded for all export names and forwarders of one directory together (real DLLs
#: need well under 2 MiB); a name RVA used by several exports is decoded once.
MAX_EXPORT_NAME_CHARS = 16 * 1024 * 1024
MAX_VERSION_SCAN = 64 * 1024 * 1024
#: ``VS_FIXEDFILEINFO`` signature hits examined before :func:`find_file_version` gives up.
MAX_VERSION_CANDIDATES = 4096

MACHINE_I386 = 0x014C
MACHINE_AMD64 = 0x8664
_MACHINE_ARCH = MappingProxyType({MACHINE_I386: "x86", MACHINE_AMD64: "x64"})

_PE32 = 0x10B
_PE32_PLUS = 0x20B
_IMAGE_SCN_CNT_CODE = 0x00000020
_IMAGE_SCN_MEM_EXECUTE = 0x20000000
_DIR_EXPORT = 0
_DIR_RESOURCE = 2

_VS_FIXEDFILEINFO_SIGNATURE = b"\xbd\x04\xef\xfe"
_VS_VERSION_INFO_KEY = "VS_VERSION_INFO".encode("utf-16-le")


@dataclass(frozen=True)
class PEExport:
    """A named export.  ``ordinal`` is biased (``Base`` + index); ``forwarder`` is set for forwarded exports."""

    name: str
    ordinal: int
    rva: int
    forwarder: Optional[str] = None


@dataclass(frozen=True)
class PESection:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int

    @property
    def executable(self) -> bool:
        return bool(self.characteristics & (_IMAGE_SCN_MEM_EXECUTE | _IMAGE_SCN_CNT_CODE))


@dataclass(frozen=True)
class PEImage:
    """Parsed headers.  ``mapped`` means the bytes are a loaded image (offset == RVA)."""

    machine: int
    is_pe32_plus: bool
    image_base: int
    size_of_image: int
    size_of_headers: int
    timestamp: int
    sections: Tuple[PESection, ...]
    data_directories: Tuple[Tuple[int, int], ...]
    mapped: bool
    data_length: int

    @property
    def arch(self) -> Optional[str]:
        """``"x64"``, ``"x86"`` or ``None`` for other machines."""
        return _MACHINE_ARCH.get(self.machine)

    def rva_span(self, rva: int) -> Optional[Tuple[int, int]]:
        """``(file offset, bytes readable from there)`` for ``rva``, or ``None`` if it has no file bytes."""
        if rva < 0:
            return None
        if self.mapped:
            return (rva, self.data_length - rva) if rva < self.data_length else None
        for section in self.sections:
            span = section.virtual_size or section.raw_size
            if section.virtual_address <= rva < section.virtual_address + span:
                delta = rva - section.virtual_address
                end = min(section.raw_offset + section.raw_size, self.data_length)
                offset = section.raw_offset + delta
                return (offset, end - offset) if delta < section.raw_size and offset < end else None
        if rva < self.size_of_headers and rva < self.data_length:
            return rva, min(self.size_of_headers, self.data_length) - rva
        return None

    def rva_to_offset(self, rva: int, size: int = 1) -> Optional[int]:
        """File offset of ``rva`` if ``size`` bytes starting there are present in the file."""
        span = self.rva_span(rva)
        if span is None or size > span[1]:
            return None
        return span[0]


@dataclass(frozen=True)
class ExportDirectory:
    dll_name: Optional[str]
    timestamp: int
    ordinal_base: int
    function_count: int
    exports: Tuple[PEExport, ...]


def parse_pe_image(data: BytesLike, *, mapped: bool = False) -> PEImage:
    """Parse the DOS header, NT headers, data directories and section table."""
    buf = as_bytes(data, limit=MAX_PE_BYTES, what="PE input")
    r = ByteReader(buf)
    if len(buf) < 0x40 or buf[:2] != b"MZ":
        raise ParseError("not a PE file: missing MZ header")
    e_lfanew = r.u32(0x3C, "e_lfanew")
    if r.bytes_at(e_lfanew, 4, "PE signature") != b"PE\x00\x00":
        raise ParseError(f"not a PE file: no PE signature at {e_lfanew:#x}")
    file_header = e_lfanew + 4
    machine = r.u16(file_header, "Machine")
    section_count = r.u16(file_header + 2, "NumberOfSections")
    timestamp = r.u32(file_header + 4, "TimeDateStamp")
    optional_size = r.u16(file_header + 16, "SizeOfOptionalHeader")
    optional = file_header + 20
    r.require(optional, optional_size, "optional header")
    magic = r.u16(optional, "optional header magic") if optional_size >= 2 else 0
    if magic == _PE32:
        directory_count_at, directories_at = 92, 96
    elif magic == _PE32_PLUS:
        directory_count_at, directories_at = 108, 112
    else:
        raise ParseError(f"unsupported optional header magic {magic:#x}")
    if optional_size < directories_at:
        raise ParseError(f"optional header is {optional_size:#x} bytes; at least {directories_at:#x} are required")
    image_base = r.u64(optional + 24, "ImageBase") if magic == _PE32_PLUS else r.u32(optional + 28, "ImageBase")
    size_of_image = r.u32(optional + 56, "SizeOfImage")
    size_of_headers = r.u32(optional + 60, "SizeOfHeaders")
    declared = r.u32(optional + directory_count_at, "NumberOfRvaAndSizes")
    usable = min(declared, 16, (optional_size - directories_at) // 8)
    directories = tuple(
        (r.u32(optional + directories_at + 8 * i, "data directory"),
         r.u32(optional + directories_at + 8 * i + 4, "data directory"))
        for i in range(usable)
    )
    if section_count > MAX_SECTIONS:
        raise ParseError(f"{section_count} sections; the cap is {MAX_SECTIONS}")
    table = optional + optional_size
    r.require(table, 40 * section_count, "section table")
    sections = []
    for i in range(section_count):
        at = table + 40 * i
        name = r.bytes_at(at, 8).split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        sections.append(PESection(
            name=name,
            virtual_size=r.u32(at + 8),
            virtual_address=r.u32(at + 12),
            raw_size=r.u32(at + 16),
            raw_offset=r.u32(at + 20),
            characteristics=r.u32(at + 36),
        ))
    return PEImage(machine, magic == _PE32_PLUS, image_base, size_of_image, size_of_headers, timestamp,
                   tuple(sections), directories, mapped, len(buf))


def _string_at_rva(r: ByteReader, image: PEImage, rva: int, what: str) -> str:
    span = image.rva_span(rva)
    if span is None:
        raise ParseError(f"{what} at RVA {rva:#x} is not backed by file data")
    offset, available = span
    raw = r.cstring(offset, offset + available, MAX_NAME_LENGTH, what)
    return raw.decode("utf-8", errors="replace")


def _table_offset(image: PEImage, rva: int, size: int, what: str) -> int:
    offset = image.rva_to_offset(rva, size)
    if offset is None:
        raise ParseError(f"{what} at RVA {rva:#x} (+{size:#x}) is not backed by file data")
    return offset


def parse_export_directory(data: BytesLike, *, mapped: bool = False,
                           image: Optional[PEImage] = None) -> ExportDirectory:
    """Parse the export directory: DLL name plus every named export in name-table order."""
    buf = as_bytes(data, limit=MAX_PE_BYTES, what="PE input")
    if image is None:
        image = parse_pe_image(buf, mapped=mapped)
    elif image.data_length != len(buf):
        raise ValueError("image was parsed from different data")
    if not image.data_directories or image.data_directories[_DIR_EXPORT][0] == 0:
        return ExportDirectory(None, 0, 0, 0, ())
    r = ByteReader(buf)
    directory_rva, directory_size = image.data_directories[_DIR_EXPORT]
    at = _table_offset(image, directory_rva, 40, "export directory")
    timestamp = r.u32(at + 4)
    name_rva = r.u32(at + 12)
    ordinal_base = r.u32(at + 16)
    function_count = r.u32(at + 20)
    name_count = r.u32(at + 24)
    functions_rva = r.u32(at + 28)
    names_rva = r.u32(at + 32)
    ordinals_rva = r.u32(at + 36)
    if function_count > MAX_EXPORTS or name_count > MAX_EXPORTS:
        raise ParseError(f"export counts {function_count}/{name_count} exceed the cap of {MAX_EXPORTS}")
    try:
        dll_name: Optional[str] = _string_at_rva(r, image, name_rva, "DLL name") if name_rva else None
    except ParseError:
        dll_name = None  # cosmetic field; exports are still usable without it
    exports: List[PEExport] = []
    # Each distinct string RVA is decoded once, and the decoded total is capped: many pointers to
    # one long name (or into one long run of bytes) must not multiply memory and time.
    decoded: Dict[int, str] = {}
    budget = MAX_EXPORT_NAME_CHARS

    def text_at(string_rva: int, what: str) -> str:
        nonlocal budget
        text = decoded.get(string_rva)
        if text is None:
            text = _string_at_rva(r, image, string_rva, what)
            budget -= len(text)
            if budget < 0:
                raise ParseError(f"export names exceed {MAX_EXPORT_NAME_CHARS} characters")
            decoded[string_rva] = text
        return text

    if name_count:
        if not function_count:
            raise ParseError("export names present but the address table is empty")
        functions = _table_offset(image, functions_rva, 4 * function_count, "export address table")
        names = _table_offset(image, names_rva, 4 * name_count, "export name pointer table")
        ordinals = _table_offset(image, ordinals_rva, 2 * name_count, "export ordinal table")
        for i in range(name_count):
            index = r.u16(ordinals + 2 * i)
            if index >= function_count:
                raise ParseError(f"export ordinal index {index} is outside the {function_count}-entry address table")
            name = text_at(r.u32(names + 4 * i), "export name")
            if not name:
                raise ParseError(f"export name #{i} is empty")
            rva = r.u32(functions + 4 * index)
            forwarder = None
            if directory_rva <= rva < directory_rva + directory_size:
                forwarder = text_at(rva, "export forwarder")
            exports.append(PEExport(name, ordinal_base + index, rva, forwarder))
    return ExportDirectory(dll_name, timestamp, ordinal_base, function_count, tuple(exports))


def parse_pe_exports(data: BytesLike, *, mapped: bool = False) -> List[PEExport]:
    """Named exports of a PE file (``mapped=True`` for a loaded image where offset == RVA)."""
    return list(parse_export_directory(data, mapped=mapped).exports)


def find_file_version(data: BytesLike, image: Optional[PEImage] = None) -> Optional[str]:
    """``"major.minor.build.revision"`` from the ``VS_FIXEDFILEINFO`` resource, or ``None``.

    The resource directory is not walked; the ``VS_VERSION_INFO`` block is
    located by its signature inside the resource data (or the whole file if
    the resource directory cannot be mapped).  At most
    :data:`MAX_VERSION_CANDIDATES` signature hits are examined; use
    :func:`scan_file_version` to tell that cap apart from a missing resource.
    """
    return scan_file_version(data, image)[0]


def scan_file_version(data: BytesLike, image: Optional[PEImage] = None) -> Tuple[Optional[str], bool]:
    """``(version, capped)``: :func:`find_file_version` plus whether the signature cap stopped the scan."""
    buf = as_bytes(data, limit=MAX_PE_BYTES, what="PE input")
    lo, hi = 0, min(len(buf), MAX_VERSION_SCAN)
    if image is not None and len(image.data_directories) > _DIR_RESOURCE:
        rva, size = image.data_directories[_DIR_RESOURCE]
        span = image.rva_span(rva) if rva else None
        if span is not None:
            lo, hi = span[0], span[0] + min(span[1], size or span[1], MAX_VERSION_SCAN)
    pos = buf.find(_VS_FIXEDFILEINFO_SIGNATURE, lo, hi)
    hits = 0
    while pos >= 0:
        hits += 1
        if hits > MAX_VERSION_CANDIDATES:
            return None, True
        key_at = buf.rfind(_VS_VERSION_INFO_KEY, max(lo, pos - 48), pos)
        if key_at >= 0 and pos + 52 <= len(buf):
            fields = [int.from_bytes(buf[pos + 4 * k:pos + 4 * k + 4], "little") for k in range(4)]
            if fields[1] == 0x00010000:
                ms, ls = fields[2], fields[3]
                return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}", False
        pos = buf.find(_VS_FIXEDFILEINFO_SIGNATURE, pos + 1, hi)
    return None, False
