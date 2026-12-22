"""Optional integration tests against the real system DLLs of the machine running the tests.

They only read the files in place; nothing taken from them is stored in the repository.

Opt-in: set SYSCALL_RESOLVER_REAL_BINARIES=1 to run them (they assert properties of operating-system
files that the repository does not control, so they never run by default, e.g. on CI runners).  They
are also skipped where the files do not exist (Linux, macOS).
"""

import os
from pathlib import Path

import pytest

from syscall_resolver.core.pe_exports import parse_pe_exports, parse_pe_image
from syscall_resolver.core.ssn_table import build_ssn_table, canonical_name
from syscall_resolver.core.stubs import detect_stubs
from syscall_resolver.core.syscall_dll import analyze_syscall_dll

WINDOWS = Path(os.environ.get("SystemRoot", r"C:\Windows"))
SYSTEM32 = WINDOWS / "System32"
SYSWOW64 = WINDOWS / "SysWOW64"
REAL = os.environ.get("SYSCALL_RESOLVER_REAL_BINARIES") == "1"
OPT_IN = "opt-in: set SYSCALL_RESOLVER_REAL_BINARIES=1 to test the system DLLs"


def need(path):
    return pytest.mark.skipif(not REAL or not path.is_file(),
                              reason=OPT_IN if not REAL else f"{path} is not available")


def stub_ssns_at_exports(data, arch):
    """{Nt name: SSN} for every export whose address holds a stub found by scanning the whole file."""
    image = parse_pe_image(data)
    stubs = {s.offset: s for s in detect_stubs(data, arch)}
    found = {}
    for export in parse_pe_exports(data):
        offset = image.rva_to_offset(export.rva)
        if offset in stubs and stubs[offset].ssn_known and export.name[:2] in ("Nt", "Zw"):
            found[canonical_name(export.name)] = stubs[offset].ssn
    return found, stubs


@need(SYSTEM32 / "ntdll.dll")
def test_real_x64_ntdll():
    data = (SYSTEM32 / "ntdll.dll").read_bytes()
    exports = parse_pe_exports(data)
    by_name = {e.name: e for e in exports}
    assert len(exports) > 1000 and by_name["NtClose"].rva == by_name["ZwClose"].rva
    table = analyze_syscall_dll(data)
    assert (table.arch, table.mismatches, table.conflicts) == ("x64", (), ())
    assert table.dll_name.lower() == "ntdll.dll" and table.file_version
    assert table.method in ("stubs", "stubs+sorted-zw")
    assert table.ssns == build_ssn_table(exports)  # the two methods agree on the whole file
    assert sorted(table.ssns) == list(range(len(table.ssns)))
    found, stubs = stub_ssns_at_exports(data, "x64")
    assert len(found) >= len(table.ssns) - len(table.filled_from_sorted)
    assert all(table.ssns[ssn] == name for name, ssn in found.items())
    assert not [s for s in stubs.values() if s.kind in ("hells_gate", "dynamic", "hooked")]


@need(SYSTEM32 / "win32u.dll")
def test_real_x64_win32u():
    data = (SYSTEM32 / "win32u.dll").read_bytes()
    table = analyze_syscall_dll(data)
    assert table.method == "stubs" and table.arch == "x64" and len(table.ssns) > 1000
    assert min(table.ssns) >= 0x1000
    found, _stubs = stub_ssns_at_exports(data, "x64")
    assert all(table.ssns[ssn] == name for name, ssn in found.items())


@need(SYSWOW64 / "ntdll.dll")
@need(SYSTEM32 / "ntdll.dll")
def test_real_wow64_ntdll_uses_x64_numbers():
    wow = analyze_syscall_dll((SYSWOW64 / "ntdll.dll").read_bytes())
    native = analyze_syscall_dll((SYSTEM32 / "ntdll.dll").read_bytes())
    assert wow.arch == "wow64" and wow.stub_kinds.get("wow64", 0) > 900
    native_by_name = {name: ssn for ssn, name in native.ssns.items()}
    shared = [(ssn, name) for ssn, name in wow.ssns.items() if name in native_by_name]
    assert len(shared) > 400 and all(native_by_name[name] == ssn for ssn, name in shared)
    found, _stubs = stub_ssns_at_exports((SYSWOW64 / "ntdll.dll").read_bytes(), "x86")
    assert len(found) > 400 and all(wow.ssns[ssn] == name for name, ssn in found.items())


@pytest.mark.parametrize("name", ["kernel32.dll", "kernelbase.dll", "user32.dll"])
def test_no_resolver_false_positives_in_system_dlls(name):
    if not REAL:
        pytest.skip(OPT_IN)
    path = SYSTEM32 / name
    if not path.is_file():
        pytest.skip(f"{path} is not available")
    kinds = {s.kind for s in detect_stubs(path.read_bytes(), "x64")}
    assert not kinds & {"hells_gate", "dynamic", "hooked"}


@pytest.mark.skipif(os.environ.get("SYSCALL_RESOLVER_SURVEY") != "1" or not SYSTEM32.is_dir(),
                    reason="opt-in: set SYSCALL_RESOLVER_SURVEY=1 to scan every PE file in System32")
def test_system32_survey_has_no_heuristic_findings():
    """No hooked/dynamic/resolver/indirect findings anywhere in a clean System32 (slow, opt-in)."""
    from syscall_resolver.core.errors import ParseError

    flagged = {}
    scanned = 0
    for path in sorted(SYSTEM32.glob("*.dll")) + sorted(SYSTEM32.glob("*.exe")):
        try:
            data = path.read_bytes()
            arch = parse_pe_image(data).arch
        except (OSError, ParseError):
            continue
        if arch is None or len(data) > 60 * 1024 * 1024:
            continue
        scanned += 1
        kinds = {s.kind for s in detect_stubs(data, arch)} & {"hells_gate", "dynamic", "hooked", "indirect"}
        if kinds:
            flagged[path.name] = sorted(kinds)
    assert scanned > 100 and flagged == {}


def loaded_image(data):
    """The section-aligned layout a loader (or a memory dump of the process) gives ``data``."""
    image = parse_pe_image(data)
    out = bytearray(image.size_of_image)
    out[:image.size_of_headers] = data[:image.size_of_headers]
    for section in image.sections:
        raw = data[section.raw_offset:section.raw_offset + section.raw_size]
        out[section.virtual_address:section.virtual_address + len(raw)] = raw
    return bytes(out)


@need(SYSTEM32 / "ntdll.dll")
def test_real_x64_ntdll_as_a_memory_dump():
    """The loaded-image layout that 'Build SSN Table From This View' falls back to gives the same table."""
    data = (SYSTEM32 / "ntdll.dll").read_bytes()
    dumped = loaded_image(data)
    from_file = analyze_syscall_dll(data)
    from_dump = analyze_syscall_dll(dumped, mapped=True)
    assert from_dump.ssns == from_file.ssns and from_dump.build_id == from_file.build_id
