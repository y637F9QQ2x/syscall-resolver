"""Tests for core.syscall_dll: SSN tables from synthetic ntdll / win32u images."""

import pytest

from syscall_resolver.core.errors import ParseError
from syscall_resolver.core.pe_exports import MAX_VERSION_CANDIDATES
from syscall_resolver.core.syscall_dll import analyze_syscall_dll, default_build_id, tables_to_database
from synth import (Export, build_pe, ntdll_x64, wow64_stub, x64_stub_win10, x86_int2e_stub, x86_native_stub)

NAMES = [(0, "AccessCheck"), (1, "WorkerFactoryWorkerReady"), (2, "AcceptConnectPort"), (3, "QuerySystemTime"),
         (4, "Close")]


def test_x64_ntdll_with_non_syscall_zw_export():
    table = analyze_syscall_dll(ntdll_x64(NAMES, non_syscall_at=3).data)
    assert table.ssns == {0: "NtAccessCheck", 1: "NtWorkerFactoryWorkerReady", 2: "NtAcceptConnectPort",
                          3: "NtQuerySystemTime", 4: "NtClose"}
    assert (table.arch, table.method, table.build_id) == ("x64", "stubs+sorted-zw", "10.0.26100.1-x64")
    assert table.filled_from_sorted == ("NtQuerySystemTime",)
    assert table.decoded_stubs == 8 and table.stub_kinds == {"direct": 8}
    assert (table.dll_name, table.file_version, table.machine) == ("ntdll.dll", "10.0.26100.1", 0x8664)
    assert table.mismatches == () and table.conflicts == ()


def test_x64_ntdll_all_stubs_decoded():
    table = analyze_syscall_dll(ntdll_x64(NAMES).data)
    assert table.method == "stubs" and table.filled_from_sorted == () and len(table.ssns) == 5


def test_win32u_without_zw_exports():
    exports = [Export("NtUserGetMessage", code=x64_stub_win10(0x1004)),
               Export("NtGdiBitBlt", code=x64_stub_win10(0x1008)),
               Export("NtUserCompositionStub", code=b"\x48\x83\xec\x28\x33\xc0\x48\x83\xc4\x28\xc3")]
    table = analyze_syscall_dll(build_pe(exports, dll_name="win32u.dll", file_version=(10, 0, 26100, 1)).data)
    assert table.ssns == {0x1004: "NtUserGetMessage", 0x1008: "NtGdiBitBlt"}
    assert (table.method, table.build_id) == ("stubs", "10.0.26100.1-x64")


def test_wow64_ntdll_uses_low_word():
    exports = []
    for ssn, name in NAMES:
        exports.append(Export("Nt" + name, code=wow64_stub(ssn, high=ssn * 3 % 7)))
        exports.append(Export("Zw" + name, alias_of="Nt" + name))
    table = analyze_syscall_dll(build_pe(exports, machine=0x14C, file_version=(10, 0, 26100, 1)).data)
    assert table.arch == "wow64" and table.build_id == "10.0.26100.1-wow64"
    assert table.ssns == {ssn: "Nt" + name for ssn, name in NAMES}
    assert table.stub_kinds == {"wow64": 10} and table.mismatches == ()


@pytest.mark.parametrize("stub, kind", [(x86_native_stub, "sysenter"), (x86_int2e_stub, "int2e")])
def test_native_x86_ntdll(stub, kind):
    exports = [Export("NtClose", code=stub(0x32)), Export("ZwClose", alias_of="NtClose")]
    table = analyze_syscall_dll(build_pe(exports, machine=0x14C, file_version=(6, 1, 7601, 1)).data)
    assert (table.arch, table.ssns, table.build_id) == ("x86", {0x32: "NtClose"}, "6.1.7601.1-x86")
    assert table.stub_kinds == {kind: 2}


def test_disagreeing_sources_are_reported_and_not_mixed():
    # Stubs laid out in reverse SSN order: the sorted-Zw heuristic is wrong for this file.
    exports = []
    for ssn, name in [(2, "A"), (1, "B"), (0, "C")]:
        exports.append(Export("Nt" + name, code=x64_stub_win10(ssn)))
        exports.append(Export("Zw" + name, alias_of="Nt" + name))
    exports.append(Export("ZwNotAStub", code=b"\xe9\x00\x00\x00\x00" + b"\xcc" * 27))
    table = analyze_syscall_dll(build_pe(exports).data)
    assert table.ssns == {2: "NtA", 1: "NtB", 0: "NtC"}  # NtNotAStub is not filled in
    assert table.mismatches == (("NtA", 0, 2), ("NtC", 2, 0))
    assert table.method == "stubs"


def test_nt_and_zw_decoding_differently_are_dropped():
    exports = [Export("NtA", code=x64_stub_win10(1)), Export("ZwA", code=x64_stub_win10(2)),
               Export("NtB", code=x64_stub_win10(3))]
    table = analyze_syscall_dll(build_pe(exports).data)
    assert table.ssns == {3: "NtB"} and table.filled_from_sorted == ()


def test_sorted_order_must_be_confirmed_before_filling():
    # One decoded stub (NtC = 5) cannot vouch for the sorted order of three Zw exports.
    hooked = b"\xe9\x00\x00\x00\x00" + b"\xcc" * 27
    exports = [Export("NtA", code=hooked), Export("ZwA", alias_of="NtA"),
               Export("NtB", code=hooked), Export("ZwB", alias_of="NtB"),
               Export("NtC", code=x64_stub_win10(2)), Export("ZwC", alias_of="NtC")]
    confirmed = analyze_syscall_dll(build_pe(exports).data)
    assert confirmed.ssns == {2: "NtC"} and confirmed.method == "stubs"  # 1 of 3 confirmed: no filling
    exports = [Export("NtZ", code=x64_stub_win10(0)), Export("ZwZ", alias_of="NtZ"),
               Export("NtA", code=hooked), Export("ZwA", alias_of="NtA"),
               Export("NtB", code=hooked), Export("ZwB", alias_of="NtB"),
               Export("NtC", code=x64_stub_win10(3)), Export("ZwC", alias_of="NtC")]
    filled = analyze_syscall_dll(build_pe(exports).data)  # 2 of 4 confirmed: gaps are filled
    assert filled.ssns == {0: "NtZ", 1: "NtA", 2: "NtB", 3: "NtC"} and filled.method == "stubs+sorted-zw"
    assert filled.filled_from_sorted == ("NtA", "NtB")


def test_two_names_with_one_ssn_are_conflicts():
    exports = [Export("NtB", code=x64_stub_win10(7)), Export("NtA", code=x64_stub_win10(7))]
    table = analyze_syscall_dll(build_pe(exports).data)
    assert table.ssns == {7: "NtA"} and table.conflicts == ((7, "NtA", "NtB"),)


def test_sorted_zw_only_when_no_stub_decodes():
    hooked = b"\xe9\x00\x00\x00\x00" + b"\xcc" * 27
    exports = []
    for name in ("A", "B"):
        exports.append(Export("Nt" + name, code=hooked))
        exports.append(Export("Zw" + name, alias_of="Nt" + name))
    table = analyze_syscall_dll(build_pe(exports).data)
    assert (table.method, table.ssns, table.decoded_stubs) == ("sorted-zw", {0: "NtA", 1: "NtB"}, 0)


def test_dll_without_syscalls():
    table = analyze_syscall_dll(build_pe([Export("DllMain", code=b"\xc3")], dll_name="user32.dll").data)
    assert (table.method, table.ssns) == ("none", {})
    assert table.build_id.startswith("user32-5f5e1000-x64")


def test_skipped_exports():
    exports = [Export("NtGood", code=x64_stub_win10(5)), Export("NtForward", forwarder="NTDLL.NtGood"),
               Export("NtNoBytes", rva=0x7000), Export("Nt", code=x64_stub_win10(6)),
               Export("NtDynamic", code=bytes.fromhex("4c 8b d1 8b 05 00 00 00 00 0f 05 c3"))]
    table = analyze_syscall_dll(build_pe(exports).data)
    assert table.ssns == {5: "NtGood"}


def test_names_the_database_rejects_are_skipped_not_fatal():
    # Regression: one export the SSN database refuses ("NtFoo@8", a decoding replacement character, a
    # name over 256 characters) made add_table reject every SSN of the DLL.
    long_name = "Nt" + "L" * 300
    exports = [Export("NtGood", code=x64_stub_win10(5)), Export("NtFoo@8", code=x64_stub_win10(6)),
               Export("Nt\ufffdX", code=x64_stub_win10(7)), Export(long_name, code=x64_stub_win10(8))]
    table = analyze_syscall_dll(build_pe(exports, file_version=(10, 0, 26100, 3)).data)
    assert table.ssns == {5: "NtGood"} and table.method == "stubs"
    assert table.rejected_names == tuple(sorted(("NtFoo@8", "Nt\ufffdX", long_name)))
    db = tables_to_database([table])
    assert dict(db["10.0.26100.3-x64"]) == {5: "NtGood"}


def test_rejected_sorted_zw_names_keep_their_ssn_slot():
    hooked = b"\xe9\x00\x00\x00\x00" + b"\xcc" * 27
    exports = []
    for name in ("A", "B@4", "C"):
        exports.append(Export("Nt" + name, code=hooked))
        exports.append(Export("Zw" + name, alias_of="Nt" + name))
    table = analyze_syscall_dll(build_pe(exports).data)
    assert (table.method, table.ssns, table.rejected_names) == ("sorted-zw", {0: "NtA", 2: "NtC"}, ("NtB@4",))
    only_bad = analyze_syscall_dll(build_pe([Export("NtFoo@8", code=x64_stub_win10(1))]).data)
    assert (only_bad.method, only_bad.ssns, only_bad.rejected_names) == ("none", {}, ("NtFoo@8",))
    assert len(tables_to_database([only_bad])) == 0


def test_capped_version_scan_is_reported():
    decoy = b"\xbd\x04\xef\xfe" + b"\x00" * 12  # VS_FIXEDFILEINFO signature without the VS_VERSION_INFO key
    exports = [Export("NtA", code=x64_stub_win10(1)), Export("DllMain", code=decoy * (MAX_VERSION_CANDIDATES + 1))]
    capped = analyze_syscall_dll(build_pe(exports).data)
    assert (capped.file_version, capped.version_scan_capped) == (None, True)
    plain = analyze_syscall_dll(build_pe(exports[:1]).data)
    assert (plain.file_version, plain.version_scan_capped) == (None, False)
    versioned = analyze_syscall_dll(ntdll_x64(NAMES).data)
    assert (versioned.file_version, versioned.version_scan_capped) == ("10.0.26100.1", False)


def test_mapped_image_and_build_id_override():
    pe = build_pe([Export("NtClose", code=x64_stub_win10(0xF)), Export("ZwClose", alias_of="NtClose")], mapped=True)
    table = analyze_syscall_dll(pe.data, mapped=True, build_id="lab-vm-1")
    assert (table.build_id, table.ssns) == ("lab-vm-1", {0xF: "NtClose"})


def test_unsupported_machine_and_bad_input():
    with pytest.raises(ParseError, match="unsupported PE machine"):
        analyze_syscall_dll(build_pe([Export("NtA", code=b"\x01\x00\x00\xd4")], machine=0xAA64, pe32_plus=True).data)
    with pytest.raises(ParseError):
        analyze_syscall_dll(b"MZ" + b"\x00" * 100)


@pytest.mark.parametrize("version, arch, dll, stamp, expected", [
    ("10.0.26100.1", "x64", "ntdll.dll", 0, "10.0.26100.1-x64"),
    (None, "wow64", "NTDLL.DLL", 0xABCDEF, "ntdll-00abcdef-wow64"),
    (None, "x86", None, 1, "pe-00000001-x86"),
    (None, "x64", "we!rd name.dll", 2, "we_rd_name-00000002-x64"),
    (None, "x64", ".dll", 3, "pe-00000003-x64"),
])
def test_default_build_id(version, arch, dll, stamp, expected):
    assert default_build_id(version, arch, dll, stamp) == expected


def test_tables_to_database_merges_one_version():
    ntdll = analyze_syscall_dll(ntdll_x64(NAMES, version=(10, 0, 26100, 7)).data)
    win32u = analyze_syscall_dll(build_pe([Export("NtUserA", code=x64_stub_win10(0x1000))], dll_name="win32u.dll",
                                          file_version=(10, 0, 26100, 7)).data)
    empty = analyze_syscall_dll(build_pe([Export("DllMain", code=b"\xc3")]).data)
    db = tables_to_database([ntdll, win32u, empty])
    assert db.builds() == ["10.0.26100.7-x64"]
    assert db["10.0.26100.7-x64"][0x1000] == "NtUserA" and len(db["10.0.26100.7-x64"]) == 6
    assert db.info("10.0.26100.7-x64").source == "ntdll.dll+win32u.dll"
