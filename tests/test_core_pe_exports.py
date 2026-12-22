"""Tests for core.pe_exports on PE files written by tests/synth.py."""

import os

import pytest

from syscall_resolver.core import pe_exports as P
from syscall_resolver.core.errors import ParseError
from synth import Export, build_pe, u32, version_resource, x64_stub_win10, x86_native_stub


def sample(**kwargs):
    exports = [
        Export("NtClose", code=x64_stub_win10(0x0F)),
        Export("ZwClose", alias_of="NtClose"),
        Export("NtAllocateVirtualMemory", code=x64_stub_win10(0x18)),
        Export("ZwAllocateVirtualMemory", alias_of="NtAllocateVirtualMemory"),
        Export("RtlForwarded", forwarder="NTDLL.RtlAllocateHeap"),
    ]
    return build_pe(exports, file_version=(10, 0, 26100, 9818), **kwargs)


def patch(data, offset, value, size=4):
    buf = bytearray(data)
    buf[offset:offset + size] = value.to_bytes(size, "little")
    return bytes(buf)


# --------------------------------------------------------------------------- happy paths


def test_pe32_plus_exports():
    pe = sample()
    exports = P.parse_pe_exports(pe.data)
    assert [e.name for e in exports] == sorted(e.name for e in exports)  # name-table order
    by_name = {e.name: e for e in exports}
    assert by_name["NtClose"].rva == by_name["ZwClose"].rva == pe.rvas["NtClose"]
    assert by_name["NtAllocateVirtualMemory"].rva == pe.rvas["NtAllocateVirtualMemory"]
    assert by_name["NtClose"].ordinal == 1 and by_name["ZwClose"].ordinal == 2
    assert by_name["RtlForwarded"].forwarder == "NTDLL.RtlAllocateHeap"
    assert by_name["NtClose"].forwarder is None
    offset = P.parse_pe_image(pe.data).rva_to_offset(by_name["NtClose"].rva, 32)
    assert pe.data[offset:offset + 32] == x64_stub_win10(0x0F)


def test_image_headers():
    pe = sample()
    image = P.parse_pe_image(pe.data)
    assert (image.machine, image.is_pe32_plus, image.image_base, image.arch) == (0x8664, True, 0x180000000, "x64")
    assert [s.name for s in image.sections] == [".text", ".rdata", ".rsrc"]
    assert image.sections[0].executable and not image.sections[1].executable
    assert image.data_directories[0] == (pe.export_dir_rva, pe.export_dir_size)
    assert len(image.data_directories) == 16 and not image.mapped
    assert image.size_of_headers == 0x200 and image.timestamp == 0x5F5E1000


def test_pe32_image():
    pe = build_pe([Export("NtClose", code=x86_native_stub(0x32))], machine=0x14C, ordinal_base=7)
    image = P.parse_pe_image(pe.data)
    assert (image.machine, image.is_pe32_plus, image.image_base, image.arch) == (0x14C, False, 0x10000000, "x86")
    [export] = P.parse_pe_exports(pe.data)
    assert (export.name, export.ordinal, export.rva) == ("NtClose", 7, pe.rvas["NtClose"])


def test_export_directory_fields():
    pe = build_pe([Export("A", code=b"\xc3"), Export("B", code=b"\xc3")], dll_name="win32u.dll", unnamed=3,
                  ordinal_base=100, timestamp=0x11223344)
    directory = P.parse_export_directory(pe.data)
    assert directory.dll_name == "win32u.dll"
    assert (directory.timestamp, directory.ordinal_base, directory.function_count) == (0x11223344, 100, 5)
    assert [(e.name, e.ordinal) for e in directory.exports] == [("A", 100), ("B", 101)]


def test_other_machines_have_no_arch():
    pe = build_pe([Export("A", code=b"\xc3")], machine=0xAA64, pe32_plus=True)
    assert P.parse_pe_image(pe.data).arch is None


def test_no_export_directory_and_no_names():
    assert P.parse_pe_exports(build_pe([Export("A", code=b"\xc3")], export_directory=False).data) == []
    ordinal_only = build_pe([], unnamed=2)
    directory = P.parse_export_directory(ordinal_only.data)
    assert directory.exports == () and directory.function_count == 2


def test_no_data_directories():
    pe = build_pe([Export("A", code=b"\xc3")])
    data = patch(pe.data, pe.field_offsets["number_of_rva_and_sizes"], 0)
    assert P.parse_pe_image(data).data_directories == ()
    assert P.parse_pe_exports(data) == []


def test_dll_name_is_optional():
    assert P.parse_export_directory(build_pe([Export("A", code=b"\xc3")], dll_name=None).data).dll_name is None
    pe = build_pe([Export("A", code=b"\xc3")])
    unmapped = patch(pe.data, pe.field_offsets["exp_name"], 0x7FFF0000)
    directory = P.parse_export_directory(unmapped)
    assert directory.dll_name is None and [e.name for e in directory.exports] == ["A"]


def test_mapped_image_layout():
    pe = build_pe([Export("NtClose", code=x64_stub_win10(0x0F))], mapped=True)
    image = P.parse_pe_image(pe.data, mapped=True)
    assert image.mapped
    [export] = P.parse_pe_exports(pe.data, mapped=True)
    assert pe.data[export.rva:export.rva + 4] == b"\x4c\x8b\xd1\xb8"
    assert image.rva_span(len(pe.data)) is None and image.rva_span(0x10) == (0x10, len(pe.data) - 0x10)


def test_rva_span_rules():
    pe = sample()
    image = P.parse_pe_image(pe.data)
    text = image.sections[0]
    assert image.rva_span(text.virtual_address) == (text.raw_offset, text.raw_size)
    assert image.rva_span(text.virtual_address + 5) == (text.raw_offset + 5, text.raw_size - 5)
    assert image.rva_span(0x40) == (0x40, image.size_of_headers - 0x40)
    assert image.rva_span(-1) is None
    assert image.rva_span(0x7FFF0000) is None
    assert image.rva_to_offset(text.virtual_address, text.raw_size + 1) is None
    assert image.rva_to_offset(text.virtual_address, 4) == text.raw_offset


def test_virtual_only_tail_has_no_file_bytes():
    pe = sample()
    data = bytearray(pe.data)
    table = pe.field_offsets["section_table"]
    data[table + 8:table + 12] = u32(0x3000)  # .text VirtualSize larger than SizeOfRawData (0x200)
    image = P.parse_pe_image(bytes(data))
    assert image.rva_span(0x1000 + 0x1F0) is not None
    assert image.rva_span(0x1000 + 0x400) is None  # inside the section, beyond its raw data


def test_find_file_version():
    pe = sample()
    image = P.parse_pe_image(pe.data)
    assert P.find_file_version(pe.data, image) == "10.0.26100.9818"
    assert P.find_file_version(pe.data) == "10.0.26100.9818"
    assert P.find_file_version(build_pe([Export("A", code=b"\xc3")]).data) is None


def test_find_file_version_needs_the_struct_version_and_key():
    pe = sample()
    signature = pe.data.find(b"\xbd\x04\xef\xfe")
    assert P.find_file_version(patch(pe.data, signature + 4, 0x00020000)) is None
    key = pe.data.find("VS_VERSION_INFO".encode("utf-16-le"))
    broken = bytearray(pe.data)
    broken[key:key + 2] = b"X\x00"
    assert P.find_file_version(bytes(broken)) is None


def test_find_file_version_falls_back_to_whole_file_when_resource_unmapped():
    pe = sample()
    rsrc_dir = pe.field_offsets["export_dir_rva"] + 16  # data directory 2
    data = patch(pe.data, rsrc_dir, 0x7FFF0000)
    assert P.find_file_version(data, P.parse_pe_image(data)) == "10.0.26100.9818"


def test_find_file_version_examines_a_bounded_number_of_signatures():
    import time

    decoy = b"\xbd\x04\xef\xfe" + b"\x00" * 12  # a signature without the VS_VERSION_INFO key in front
    block = version_resource((10, 0, 26100, 9818))
    assert P.find_file_version(decoy * 10 + block) == "10.0.26100.9818"
    assert P.find_file_version(decoy * (P.MAX_VERSION_CANDIDATES - 1) + block) == "10.0.26100.9818"
    started = time.perf_counter()
    assert P.find_file_version(decoy * 5000 + block) is None  # gave up after MAX_VERSION_CANDIDATES hits
    if os.environ.get("SYSCALL_RESOLVER_PERF"):
        assert time.perf_counter() - started < 30


def test_scan_file_version_tells_the_cap_from_a_missing_version():
    decoy = b"\xbd\x04\xef\xfe" + b"\x00" * 12
    block = version_resource((10, 0, 26100, 9818))
    assert P.scan_file_version(decoy * 5000 + block) == (None, True)
    assert P.scan_file_version(decoy * (P.MAX_VERSION_CANDIDATES - 1) + block) == ("10.0.26100.9818", False)
    assert P.scan_file_version(decoy * 10) == (None, False)
    assert P.scan_file_version(b"") == (None, False)


def _shared_name_pe(count):
    """A PE with ``count`` named exports; every name pointer still points to its own string."""
    long_name = "A" * P.MAX_NAME_LENGTH
    exports = [Export(long_name, code=b"\xc3")] + [Export(f"B{i:05d}", alias_of=long_name) for i in range(count - 1)]
    pe = build_pe(exports)
    names = _table(pe, "exp_names")
    first = int.from_bytes(pe.data[names:names + 4], "little")  # "AAAA..." sorts first
    return pe, names, first


def test_repeated_name_pointers_are_decoded_once():
    pe, names, first = _shared_name_pe(4096)
    data = bytearray(pe.data)
    for i in range(4096):
        data[names + 4 * i:names + 4 * i + 4] = u32(first)
    offset = P.parse_pe_image(bytes(data)).rva_to_offset(first)
    data[offset:offset + P.MAX_NAME_LENGTH] = b"\xff" * P.MAX_NAME_LENGTH  # decodes to 4096 U+FFFD
    exports = P.parse_pe_exports(bytes(data))
    assert len(exports) == 4096 and exports[0].name == "�" * P.MAX_NAME_LENGTH
    assert all(export.name is exports[0].name for export in exports)  # one string object, not 4096 copies


def test_export_name_characters_are_capped(monkeypatch):
    pe, names, first = _shared_name_pe(64)
    data = bytearray(pe.data)
    for i in range(64):  # distinct pointers into one long run: memoization alone does not help
        data[names + 4 * i:names + 4 * i + 4] = u32(first + i)
    assert len(P.parse_pe_exports(bytes(data))) == 64
    monkeypatch.setattr(P, "MAX_EXPORT_NAME_CHARS", 10_000)
    with pytest.raises(ParseError, match="export names exceed"):
        P.parse_pe_exports(bytes(data))


# --------------------------------------------------------------------------- malformed input


@pytest.mark.parametrize("data", [b"", b"MZ", b"\x00" * 64, b"PK" + b"\x00" * 200])
def test_not_a_pe(data):
    with pytest.raises(ParseError):
        P.parse_pe_image(data)


@pytest.mark.parametrize("field, value, size", [
    ("e_lfanew", 0x7FFFFFF0, 4),
    ("e_lfanew", 0x10, 4),
    ("magic", 0x107, 2),
    ("size_of_optional_header", 0x50, 2),
    ("size_of_optional_header", 0xFFFF, 2),
    ("number_of_sections", 97, 2),
    ("number_of_sections", 90, 2),
    ("export_dir_rva", 0x7FFF0000, 4),
    ("exp_nfuncs", P.MAX_EXPORTS + 1, 4),
    ("exp_nnames", P.MAX_EXPORTS + 1, 4),
    ("exp_nfuncs", 0, 4),
    ("exp_functions", 0x7FFF0000, 4),
    ("exp_names", 0x7FFF0000, 4),
    ("exp_ordinals", 0x7FFF0000, 4),
    ("exp_nnames", 200, 4),
])
def test_malformed_headers_raise_parse_error(field, value, size):
    pe = sample()
    data = patch(pe.data, pe.field_offsets[field], value, size)
    with pytest.raises(ParseError):
        P.parse_pe_exports(data)


def test_bad_pe_signature():
    pe = sample()
    with pytest.raises(ParseError, match="PE signature"):
        P.parse_pe_image(patch(pe.data, 0x80, 0x00004550 ^ 0x01000000))


def _table(pe, field):
    image = P.parse_pe_image(pe.data)
    rva = int.from_bytes(pe.data[pe.field_offsets[field]:pe.field_offsets[field] + 4], "little")
    return image.rva_to_offset(rva)


def test_ordinal_out_of_range():
    pe = sample()
    with pytest.raises(ParseError, match="ordinal index"):
        P.parse_pe_exports(patch(pe.data, _table(pe, "exp_ordinals"), 0x7FFF, 2))


def test_name_pointer_unmapped():
    pe = sample()
    with pytest.raises(ParseError, match="not backed"):
        P.parse_pe_exports(patch(pe.data, _table(pe, "exp_names"), 0x7FFF0000))


def test_empty_name():
    pe = sample()
    names = _table(pe, "exp_names")
    first = P.parse_pe_image(pe.data).rva_to_offset(int.from_bytes(pe.data[names:names + 4], "little"))
    with pytest.raises(ParseError, match="empty"):
        P.parse_pe_exports(patch(pe.data, first, 0, 1))


def test_unterminated_name():
    pe = sample()
    image = P.parse_pe_image(pe.data)
    names = _table(pe, "exp_names")
    first = image.rva_to_offset(int.from_bytes(pe.data[names:names + 4], "little"))
    rdata = image.sections[1]
    data = bytearray(pe.data)
    data[first:rdata.raw_offset + rdata.raw_size] = b"A" * (rdata.raw_offset + rdata.raw_size - first)
    with pytest.raises(ParseError, match="unterminated"):
        P.parse_pe_exports(bytes(data))


def test_name_length_cap(monkeypatch):
    pe = build_pe([Export("A" * 64, code=b"\xc3")])
    monkeypatch.setattr(P, "MAX_NAME_LENGTH", 16)
    with pytest.raises(ParseError):
        P.parse_pe_exports(pe.data)


def test_every_truncation_is_a_clean_error():
    data = sample().data
    for cut in range(0, len(data), 7):
        try:
            P.parse_pe_exports(data[:cut])
            P.find_file_version(data[:cut])
        except ParseError:
            pass


def test_input_cap_and_types(monkeypatch):
    with pytest.raises(TypeError):
        P.parse_pe_image("MZ")
    monkeypatch.setattr(P, "MAX_PE_BYTES", 100)
    with pytest.raises(ParseError, match="hard cap"):
        P.parse_pe_image(b"MZ" + b"\x00" * 200)


def test_image_from_other_data_is_rejected():
    pe = sample()
    image = P.parse_pe_image(pe.data)
    with pytest.raises(ValueError):
        P.parse_export_directory(pe.data + b"\x00", image=image)
