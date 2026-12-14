"""Tests for core.scanner: stub detection combined with SSN resolution."""

import pytest

from syscall_resolver.core.scanner import (UNRESOLVED_FACTOR, ResolvedSyscall, resolve_stub, resolve_stubs,
                                           scan_syscalls, select_builds)
from syscall_resolver.core.ssn_table import SsnDatabase
from syscall_resolver.core.stubs import SyscallStub, detect_stubs
from synth import LAB_NEW as NEW
from synth import LAB_OLD as OLD
from synth import NEW_NAME, OLD_NAME, RENUMBERED_SSN, lab_database, u32, wow64_stub, x64_stub_win10, x86_native_stub


def database():
    return lab_database()  # synthetic: two builds that disagree on RENUMBERED_SSN only


def test_unambiguous_resolution():
    [r] = scan_syscalls(b"\x90" * 4 + x64_stub_win10(0x18), "x64", database())
    assert (r.offset, r.address, r.ssn, r.names, r.kind) == (4, 4, 0x18, ["NtAllocateVirtualMemory"], "direct")
    assert r.confidence == 0.95 and r.builds == [OLD, NEW] and r.table_arch == "x64"
    assert r.name == "NtAllocateVirtualMemory" and r.ssn_known and not r.ambiguous
    assert r.instruction_bytes == x64_stub_win10(0x18)[:20] and r.detail == "syscall"


def test_ambiguous_ssn_lowers_confidence_and_build_filter_resolves_it():
    db = database()
    [r] = scan_syscalls(x64_stub_win10(RENUMBERED_SSN), "x64", db)
    assert r.names == [NEW_NAME, OLD_NAME]  # tie: alphabetical
    assert r.ambiguous and r.confidence == pytest.approx(0.95 * 0.5)
    assert r.builds == [NEW]
    [old] = scan_syscalls(x64_stub_win10(RENUMBERED_SSN), "x64", db, "65000.1")
    assert old.names == [OLD_NAME] and old.confidence == 0.95 and old.builds == [OLD]


def test_unknown_ssn_and_dynamic_stub():
    db = database()
    [unknown] = scan_syscalls(x64_stub_win10(0x777), "x64", db)
    assert unknown.names == [] and unknown.confidence == pytest.approx(0.95 * UNRESOLVED_FACTOR)
    assert unknown.table_arch is None and unknown.name is None
    [dynamic] = scan_syscalls(bytes.fromhex("4c 8b d1 8b 05 00 01 00 00 0f 05 c3"), "x64", db)
    assert (dynamic.kind, dynamic.ssn, dynamic.names, dynamic.confidence) == ("dynamic", -1, [], 0.7)
    assert not dynamic.ssn_known


def test_build_selection():
    db = database()
    assert select_builds(db, None) is None and select_builds(db, "  ") is None
    assert select_builds(db, "65000") == [OLD, NEW]
    with pytest.raises(ValueError, match="no SSN table matches build '7601'"):
        select_builds(db, "7601")
    with pytest.raises(ValueError):
        scan_syscalls(b"", "x64", db, "7601")
    with pytest.raises(ValueError, match="known builds: none"):
        select_builds(SsnDatabase(), "1")


def test_min_confidence_and_base():
    db = database()
    data = x64_stub_win10(0x18) + x64_stub_win10(RENUMBERED_SSN)
    results = scan_syscalls(data, "x64", db, base=0x140001000, min_confidence=0.9)
    assert [(r.address, r.offset) for r in results] == [(0x140001000, 0)]


def test_wow64_prefers_wow64_tables_then_x64():
    db = database()
    [fallback] = scan_syscalls(wow64_stub(0x18, high=2), "x86", db)
    assert (fallback.kind, fallback.names, fallback.table_arch) == ("wow64", ["NtAllocateVirtualMemory"], "x64")
    db.add_table("10.0.65000.2-wow64", {0x18: "NtWow64Specific"}, arch="wow64")
    [preferred] = scan_syscalls(wow64_stub(0x18), "x86", db)
    assert (preferred.names, preferred.table_arch) == (["NtWow64Specific"], "wow64")


def test_native_x86_needs_x86_tables():
    db = database()
    [r] = scan_syscalls(x86_native_stub(0x18), "x86", db)
    assert r.kind == "sysenter" and r.names == []
    db.add_table("6.1.7601.1-x86", {0x18: "NtX86Name"}, arch="x86")
    [r] = scan_syscalls(x86_native_stub(0x18), "x86", db)
    assert (r.names, r.table_arch) == (["NtX86Name"], "x86")


def test_hooked_and_resolver_results():
    data = bytearray(b"".join(x64_stub_win10(0x16 + i) for i in range(5)))
    data[2 * 32:2 * 32 + 5] = b"\xe9" + u32(0x1000)
    resolver = bytes.fromhex("81 38 4c 8b d1 b8 75 10 0f b6 50 05 0f b6 40 04 c1 e2 08 0b c2 c3")
    results = scan_syscalls(bytes(data) + resolver, "x64", database())
    hooked = next(r for r in results if r.kind == "hooked")
    assert (hooked.ssn, hooked.names, hooked.confidence) == (0x18, ["NtAllocateVirtualMemory"], 0.8)
    gate = next(r for r in results if r.kind == "hells_gate")
    assert (gate.ssn, gate.names, gate.confidence, gate.offset) == (-1, [], 0.75, 160)
    assert [r for r in scan_syscalls(bytes(data) + resolver, "x64", database(), recover_hooked=False,
                                     find_resolvers=False) if r.kind in ("hooked", "hells_gate")] == []


def test_resolve_stubs_directly():
    db = database()
    stubs = detect_stubs(x64_stub_win10(0x18) + x64_stub_win10(0x99))
    results = resolve_stubs(stubs, db, base=0x1000, min_confidence=0.6)
    assert [(r.address, r.name) for r in results] == [(0x1000, "NtAllocateVirtualMemory")]
    single = resolve_stub(SyscallStub(0, 0x18, "unknown-kind", b"\x00"), db)
    assert (single.names, single.confidence) == ([], 1.0)
    assert isinstance(single, ResolvedSyscall)


def test_scan_looks_each_ssn_up_once_and_shares_the_name_lists():
    # Regression: every stub re-ran SsnDatabase.resolve (a walk over every selected build) and copied
    # every candidate name and agreeing build id, so a scan cost O(stubs x builds) time and memory.
    db = SsnDatabase()
    for b in range(64):
        db.add_table(f"10.0.{b}.1-x64", {s: f"Nt{b:03d}_{s:02d}" for s in range(4)})
    calls = []
    real_resolve = db.resolve

    def counting_resolve(*args, **kwargs):
        calls.append(args)
        return real_resolve(*args, **kwargs)

    db.resolve = counting_resolve
    data = b"".join(x64_stub_win10(i % 4) for i in range(200))
    results = scan_syscalls(data, "x64", db, base=0x1000)
    assert len(results) == 200 and len(calls) == 4
    assert len(results[0].names) == 64 and len(results[0].builds) == 1
    assert results[0].names is results[4].names and results[0].builds is results[4].builds
    db.resolve = real_resolve
    expected = [resolve_stub(stub, db, None, 0x1000) for stub in detect_stubs(data, "x64", base=0x1000)]
    assert results == expected  # the same findings as resolving each stub on its own
    calls.clear()
    db.resolve = counting_resolve
    again = resolve_stubs(detect_stubs(data, "x64"), db, base=0x1000)
    assert again == expected and len(calls) == 4
