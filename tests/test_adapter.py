"""Tests for bn_adapter against the fake Binary Ninja API."""

import json
import os
import sys

import binaryninja as bn
import pytest

from syscall_resolver import bn_adapter as A
from syscall_resolver.core.errors import ParseError
from syscall_resolver.core.report import format_comment
from syscall_resolver.core.scanner import ResolvedSyscall
from syscall_resolver.core.ssn_table import FORMAT_NAME, SsnDatabase

R, W, X = bn.SegmentFlag.SegmentReadable, bn.SegmentFlag.SegmentWritable, bn.SegmentFlag.SegmentExecutable
PROTOTYPE = bn.Type("NTSTATUS NtAllocateVirtualMemory(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG)")


def res(address, names=("NtAllocateVirtualMemory",), ssn=0x18, kind="direct", confidence=0.95):
    return ResolvedSyscall(offset=0, ssn=ssn, names=list(names), kind=kind, confidence=confidence, address=address,
                           detail="syscall")


def view(data=b"\x90" * 0x100, start=0x1000, **kwargs):
    return bn.BinaryView(data, start=start, **kwargs)


# --------------------------------------------------------------------------- BN -> core


def test_architecture_mapping():
    assert A.view_arch(view(arch="x86_64")) == "x64"
    assert A.view_arch(view(arch="x86")) == "x86"
    assert A.view_arch(view(arch="aarch64")) is None
    assert A.view_arch(view(arch=None)) is None and A.view_arch(None) is None
    bv = view(arch="x86_64")
    assert A.function_arch(bv.add_fake_function(0x1000, 0x1010)) == "x64"
    assert A.function_arch(bv.add_fake_function(0x1010, 0x1020, arch=bn.Architecture("x86"))) == "x86"


def test_merge_ranges():
    assert A.merge_ranges([(5, 10), (0, 3), (3, 4), (9, 12), (20, 20), (30, 25)]) == [(0, 4), (5, 12)]
    assert A.merge_ranges([]) == []


def test_view_ranges():
    segments = [bn.Segment(0x1000, 0x1100, R | X), bn.Segment(0x2000, 0x2100, R | W), bn.Segment(0x3000, 0x3100, X)]
    bv = view(segments=segments)
    assert A.view_ranges(bv) == ([(0x1000, 0x1100)], "1 executable segment(s)")
    assert A.view_ranges(bv, executable_only=False) == ([(0x1000, 0x1100), (0x2000, 0x2100)], "2 readable segment(s)")
    data_only = view(segments=[bn.Segment(0x2000, 0x2100, R | W)])
    assert A.view_ranges(data_only) == ([(0x2000, 0x2100)], "all readable segments (none is executable)")
    raw = view(b"\x00" * 0x40, start=0, segments=[])
    assert A.view_ranges(raw) == ([(0, 0x40)], "whole view (no segments)")


def test_function_ranges():
    bv = view()
    func = bv.add_fake_function(0x1000, ranges=[(0x1010, 0x1020), (0x1000, 0x1010), (0x1040, 0x1048)])
    assert A.function_ranges(func) == [(0x1000, 0x1020), (0x1040, 0x1048)]


def test_iter_regions_overlap_and_coverage():
    data = bytes(range(100))
    bv = view(data)
    regions = list(A.iter_regions(bv, [(0x1000, 0x1064)], chunk_size=40, overlap=8))
    assert [(r.start, len(r.data)) for r in regions] == [(0x1000, 40), (0x1020, 48), (0x1048, 28)]
    for region in regions:
        assert region.data == data[region.start - 0x1000:region.start - 0x1000 + len(region.data)]
    beyond = list(A.iter_regions(bv, [(0x1050, 0x2000)], chunk_size=0x1000, overlap=8))
    assert [(r.start, r.data) for r in beyond] == [(0x1050, data[0x50:])]
    with pytest.raises(ValueError):
        list(A.iter_regions(bv, [(0x1000, 0x1010)], chunk_size=8, overlap=8))


def test_chunks_are_small_and_overlap_by_the_context_span():
    assert A.CHUNK_OVERLAP < A.CHUNK_SIZE <= 1 << 20


def test_owned_intervals_partition_each_range():
    bv = view(bytes(range(256)) * 4)
    for chunk, overlap in ((40, 8), (40, 9), (0x100, 0x40), (0x1000, 8)):
        for start, end in ((0x1000, 0x1064), (0x1003, 0x1400), (0x1100, 0x1101)):
            regions = list(A.iter_regions(bv, [(start, end)], chunk_size=chunk, overlap=overlap))
            owned = [(r.own_start, r.own_end) for r in regions]
            assert owned[0][0] == start and owned[-1][1] == end
            assert all(a[1] == b[0] for a, b in zip(owned, owned[1:]))  # no gap, no double ownership
            for region in regions:
                assert region.start <= region.own_start < region.own_end <= region.start + len(region.data)
                if region.own_start != start:
                    assert region.own_start - region.start >= overlap // 2  # context before
                if region.own_end != end:
                    assert region.start + len(region.data) - region.own_end >= overlap // 2  # context after
    whole = A.ScanRegion(0x10, b"abc")
    assert (whole.own_start, whole.own_end) == (0x10, 0x13) and whole.owns(0x12) and not whole.owns(0x13)


def test_raw_file_bytes():
    raw = view(b"MZ-raw-file", start=0, view_type="Raw")
    mapped = view(b"mapped-image", start=0x180000000, parent_view=raw)
    assert A.raw_file_bytes(mapped) == b"MZ-raw-file"
    assert A.raw_file_bytes(raw) == b"MZ-raw-file"
    with pytest.raises(ValueError):
        A.raw_file_bytes(mapped, limit=4)


def test_annotation_address_snaps_to_instruction_start():
    bv = view()
    bv.add_fake_function(0x1000, 0x1020, instruction_starts=[0x1000, 0x1003, 0x1008])
    assert A.annotation_address(bv, 0x1005) == 0x1003
    assert A.annotation_address(bv, 0x1000) == 0x1000
    assert A.annotation_address(bv, 0x1080) == 0x1080


# --------------------------------------------------------------------------- core -> BN annotations


def test_comments_and_tags_are_idempotent():
    bv = view()
    func = bv.add_fake_function(0x1000, 0x1020)
    func.set_comment_at(0x1000, "user note")
    results = [res(0x1000), res(0x1080, names=(), ssn=-1, kind="dynamic", confidence=0.7)]
    summary = A.apply_results(bv, results, rename=False, prototypes=False)
    assert (summary.comments, summary.tags, summary.errors) == (2, 2, 0)
    assert func.comments[0x1000] == "user note\n" + format_comment(results[0])
    assert bv.comments[0x1080] == format_comment(results[1])
    assert bv.get_tag_type("Syscall").icon == "\u2699"
    assert [t.data for t in func.address_tags[0x1000]] == [format_comment(results[0])]  # address tag in a function
    assert [t.data for t in bv.tags[0x1080]] == [format_comment(results[1])]  # data tag outside functions
    assert 0x1000 not in bv.tags and bv.undo_groups == 1
    again = A.apply_results(bv, results, rename=False, prototypes=False)
    assert again.tags == 0 and len(func.address_tags[0x1000]) == 1 and len(bv.tags[0x1080]) == 1
    assert func.comments[0x1000] == "user note\n" + format_comment(results[0])
    changed = [res(0x1000, confidence=0.5), res(0x1080, names=(), ssn=-1, kind="dynamic", confidence=0.6)]
    assert A.apply_results(bv, changed, rename=False, prototypes=False).tags == 2
    assert [t.data for t in bv.all_tags()[0x1000]] == [format_comment(changed[0])]
    assert [t.data for t in bv.all_tags()[0x1080]] == [format_comment(changed[1])]
    assert len([m for m in bv.mutations if m[0] == "tag_type"]) == 1


def test_comments_and_tags_can_be_disabled():
    bv = view()
    summary = A.apply_results(bv, [res(0x1000)], comments=False, tags=False, rename=False, prototypes=False)
    assert (summary.comments, summary.tags) == (0, 0) and not bv.comments and not bv.all_tags()
    assert bv.get_tag_type("Syscall") is None


def test_comment_lands_on_instruction_start_inside_functions():
    bv = view()
    func = bv.add_fake_function(0x1000, 0x1020, instruction_starts=[0x1000, 0x1004])
    A.apply_results(bv, [res(0x1006, names=(), ssn=-1, kind="hells_gate", confidence=0.75)])
    assert 0x1004 in func.comments and 0x1004 in func.address_tags and not bv.tags


def test_shared_code_is_annotated_in_every_function():
    bv = view()
    first = bv.add_fake_function(0x1000, 0x1020)
    second = bv.add_fake_function(0x0FF0, ranges=[(0x0FF0, 0x1000), (0x1000, 0x1010)])
    summary = A.apply_results(bv, [res(0x1004)], rename=False, prototypes=False)
    assert summary.tags == 1 and 0x1004 in first.address_tags and 0x1004 in second.address_tags
    assert first.comments[0x1004] == second.comments[0x1004]


def test_rename_only_analysis_generated_names():
    bv = view()
    auto = bv.add_fake_function(0x1000, 0x1020)
    user = bv.add_fake_function(0x1020, 0x1040, name="my_stub", user_name=True)
    export = bv.add_fake_function(0x1040, 0x1060, name="NtClose")
    other_export = bv.add_fake_function(0x1060, 0x1080, name="SomeExport")
    summary = A.apply_results(bv, [res(0x1000), res(0x1020), res(0x1040, names=("NtClose",), ssn=0xF),
                                   res(0x1060)], prototypes=False)
    assert auto.name == "NtAllocateVirtualMemory" and not auto.symbol.auto
    assert (user.name, export.name, other_export.name) == ("my_stub", "NtClose", "SomeExport")
    assert (summary.renamed, summary.kept_user_names) == (1, 2)
    again = A.apply_results(bv, [res(0x1000)], prototypes=False)
    assert (again.renamed, again.kept_user_names) == (0, 0)


def test_rename_skips_ambiguous_unknown_and_non_function_addresses():
    bv = view()
    func = bv.add_fake_function(0x1000, 0x1020)
    summary = A.apply_results(bv, [res(0x1000, names=("NtA", "NtB"))])
    assert summary.ambiguous == 1 and func.name == "sub_1000"
    A.apply_results(bv, [res(0x1000, names=(), ssn=-1, kind="dynamic"), res(0x1010)])
    assert func.name == "sub_1000"


def test_rename_avoids_name_clashes():
    bv = view()
    func = bv.add_fake_function(0x1000, 0x1020)
    imported = bn.Symbol(bn.SymbolType.ImportedFunctionSymbol, 0x9000, "NtAllocateVirtualMemory")
    bv.other_symbols.append(imported)
    A.apply_results(bv, [res(0x1000)], prototypes=False)
    assert func.name == "NtAllocateVirtualMemory_1000"
    assert A.apply_results(bv, [res(0x1000)], prototypes=False).kept_user_names == 0


def test_prototype_from_view_type_library():
    bv = view(type_libraries=[bn.TypeLibrary("ntdll.dll", {"NtAllocateVirtualMemory": PROTOTYPE})])
    func = bv.add_fake_function(0x1000, 0x1020)
    summary = A.apply_results(bv, [res(0x1000)])
    assert (summary.renamed, summary.typed) == (1, 1) and func.user_type is PROTOTYPE


def test_prototype_from_platform_library_and_zw_spelling():
    library = bn.TypeLibrary("ntdll.dll", {"ZwAllocateVirtualMemory": PROTOTYPE})
    bv = view(platform=bn.Platform("windows-x86_64", type_libraries=[library]))
    func = bv.add_fake_function(0x1000, 0x1020)
    assert A.apply_results(bv, [res(0x1000)], rename=False).typed == 1
    assert func.user_type is PROTOTYPE and func.name == "sub_1000"
    assert library in bv.type_libraries


def test_prototype_is_not_forced():
    bv = view(type_libraries=[bn.TypeLibrary("ntdll.dll", {"NtAllocateVirtualMemory": PROTOTYPE})])
    typed = bv.add_fake_function(0x1000, 0x1020)
    typed.has_user_type = True
    missing = bv.add_fake_function(0x1020, 0x1040)
    summary = A.apply_results(bv, [res(0x1000), res(0x1020, names=("NtNotInLibrary",))])
    assert summary.typed == 0 and typed.user_type is None and missing.user_type is None
    no_libraries = view()
    no_libraries.add_fake_function(0x1000, 0x1020)
    assert A.apply_results(no_libraries, [res(0x1000)]).typed == 0


def test_prototype_tuple_return_and_missing_api():
    class TupleView(bn.BinaryView):
        def import_library_object(self, name, lib=None):
            return (lib, PROTOTYPE) if name == "NtAllocateVirtualMemory" else None

    bv = TupleView(b"\x90" * 0x40, start=0x1000)
    func = bv.add_fake_function(0x1000, 0x1020)
    assert A.apply_results(bv, [res(0x1000)]).typed == 1 and func.user_type is PROTOTYPE

    class NoImport(bn.BinaryView):
        import_library_object = None

    plain = NoImport(b"\x90" * 0x40, start=0x1000)
    plain.add_fake_function(0x1000, 0x1020)
    assert A.apply_results(plain, [res(0x1000)]).typed == 0


def test_undo_fallback_and_empty_batches():
    class LegacyUndo(bn.BinaryView):
        undoable_transaction = None

    bv = LegacyUndo(b"\x90" * 0x40, start=0x1000)
    A.apply_results(bv, [res(0x1000)])
    assert bv.undo_groups == 1 and bv.open_undo is None
    assert A.apply_results(bv, []) == A.ApplySummary() and bv.undo_groups == 1


def test_annotation_reports_progress_and_can_be_cancelled():
    bv = view(b"\x90" * 0x2000)
    results = [res(0x1000 + i, names=(), ssn=-1, kind="dynamic", confidence=0.6) for i in range(2500)]
    polls, updates = [], []

    def should_cancel():
        polls.append(len(polls))
        return len(polls) > 1  # true from the second poll on

    summary = A.apply_results(bv, results, rename=False, prototypes=False, should_cancel=should_cancel,
                              progress=lambda done, total: updates.append((done, total)))
    assert summary.cancelled and len(polls) == 2
    assert updates == [(A.APPLY_BATCH, 2500), (2 * A.APPLY_BATCH, 2500)]
    assert summary.comments == len(bv.comments) == 2 * A.APPLY_BATCH < 2500
    assert bv.undo_groups == 1  # the partial batch is still one undo step
    complete = A.apply_results(view(b"\x90" * 0x2000), results, rename=False, prototypes=False,
                               should_cancel=lambda: False)
    assert not complete.cancelled and complete.comments == 2500


def test_one_failing_address_does_not_abort_the_batch():
    bv = view()
    broken = bv.add_fake_function(0x1000, 0x1020)

    def explode(addr, comment):
        raise RuntimeError("boom")

    broken.set_comment_at = explode
    summary = A.apply_results(bv, [res(0x1000), res(0x1080)], rename=False, prototypes=False)
    assert summary.errors == 1 and summary.comments == 1 and 0x1080 in bv.comments
    assert ("warn", "could not annotate 0x1000: boom", "Syscall Resolver") in bn.LOG


def test_dedupe_by_address():
    low, high, other = res(0x2000, confidence=0.5), res(0x2000, confidence=0.9), res(0x1000)
    assert A.dedupe_by_address([low, other, high]) == [other, high]
    assert A.dedupe_by_address([high, low]) == [high]


def test_dedupe_resolves_overlapping_chunk_edge_matches():
    def finding(address, size, kind="direct", ssn=0x18, confidence=0.9):
        return ResolvedSyscall(offset=0, ssn=ssn, names=[], kind=kind, confidence=confidence, address=address,
                               instruction_bytes=b"\x90" * size)

    direct = finding(0x10BD, 10, confidence=0.45)  # e.g. an SSN whose name differs between builds
    truncated = finding(0x10C2, 5, kind="dynamic", ssn=-1, confidence=0.6)  # same bytes, "mov eax" cut off
    assert A.dedupe_by_address([truncated, direct]) == [direct]  # a known SSN beats a run-time one
    longer, shorter = finding(0x2000, 11, "dynamic", -1, 0.7), finding(0x2006, 5, "dynamic", -1, 0.6)
    assert A.dedupe_by_address([shorter, longer]) == [longer]
    resolver = finding(0x3000, 20, "hells_gate", -1, 0.85)
    inner = finding(0x3008, 6, "dynamic", -1, 0.6)
    assert A.dedupe_by_address([resolver, inner]) == [inner]
    neighbours = [finding(0x4000, 0x20), finding(0x4020, 0x20)]  # adjacent, not overlapping
    assert A.dedupe_by_address(list(reversed(neighbours))) == neighbours


def test_fallbacks_for_missing_api_pieces():
    class Minimal(bn.BinaryView):
        get_symbols_by_name = None
        get_type_library = None
        get_tags_at = None
        undoable_transaction = None
        commit_undo_actions = None

    bv = Minimal(b"\x90" * 0x40, start=0x1000, platform=bn.Platform("windows-x86_64"))
    func = bv.add_fake_function(0x1000, 0x1020)
    func.get_instruction_containing_address = None
    summary = A.apply_results(bv, [res(0x1000)])
    assert (summary.renamed, summary.typed, summary.tags, summary.comments) == (1, 0, 1, 1)
    assert func.name == "NtAllocateVirtualMemory" and bv.open_undo is not None  # begin without commit


def test_platform_library_without_add_type_library():
    class NoAdd(bn.BinaryView):
        add_type_library = None

    library = bn.TypeLibrary("ntdll.dll", {"NtAllocateVirtualMemory": PROTOTYPE})
    bv = NoAdd(b"\x90" * 0x40, start=0x1000, platform=bn.Platform("windows-x86_64", type_libraries=[library]))
    func = bv.add_fake_function(0x1000, 0x1020)
    assert A.apply_results(bv, [res(0x1000)]).typed == 1 and func.user_type is PROTOTYPE
    assert bv.type_libraries == []


def test_function_without_symbol_and_instruction_lookup_miss():
    bv = view()
    func = bv.add_fake_function(0x1000, 0x1020)
    func._symbol = None
    func.get_instruction_containing_address = lambda addr, arch=None: None
    assert A.annotation_address(bv, 0x1004) == 0x1004
    assert A.apply_results(bv, [res(0x1000)], prototypes=False).renamed == 1
    assert func.name == "NtAllocateVirtualMemory"


def test_foreign_tags_are_left_alone():
    bv = view()
    bv.create_tag_type("Bookmarks", "B")
    bv.add_tag(0x1000, "Bookmarks", "mine")
    bv.create_tag_type("Syscall", "S")
    bv.add_tag(0x1000, "Syscall", "written by hand")
    assert A.apply_results(bv, [res(0x1000)], rename=False, prototypes=False).tags == 1
    assert [(t.type.name, t.data) for t in bv.tags[0x1000]] == [
        ("Bookmarks", "mine"), ("Syscall", "written by hand"), ("Syscall", format_comment(res(0x1000)))]


# --------------------------------------------------------------------------- files


def test_database_files_round_trip_through_the_file_helpers(tmp_path):
    # Moved from test_core_ssn_table: the core only converts bytes, the adapter reads and writes files.
    db = SsnDatabase()
    db.add_table("10.0.19041.1-x64", {0x18: "NtAllocateVirtualMemory"}, source="ntdll.dll")
    db.add_table("10.0.26100.1-wow64", {0x1EA: "NtWow64AllocateVirtualMemory64"}, arch="wow64")
    for name, blob in (("db.json", db.to_json_bytes()), ("db.json.gz", db.to_gzip_bytes())):
        A.write_file_atomic(str(tmp_path / name), blob)
        loaded = SsnDatabase.from_bytes(A.read_regular_file(str(tmp_path / name), 1 << 20))
        assert loaded == db and loaded.info("10.0.26100.1-wow64").arch == "wow64"
        assert loaded.info("10.0.19041.1-x64").source == "ntdll.dll"
    assert (tmp_path / "db.json.gz").read_bytes()[:2] == b"\x1f\x8b"
    assert json.loads((tmp_path / "db.json").read_bytes())["format"] == FORMAT_NAME
    assert sorted(p.name for p in tmp_path.iterdir()) == ["db.json", "db.json.gz"]  # no .part file left


def test_read_regular_file_size_cap(tmp_path):
    # Moved from test_core_ssn_table's load size cap.
    path = tmp_path / "big.json"
    path.write_bytes(b" " * 100)
    assert A.read_regular_file(str(path), 100) == b" " * 100
    with pytest.raises(ParseError, match="larger"):
        A.read_regular_file(str(path), 10)


def test_read_regular_file_rejects_special_files(tmp_path):
    with pytest.raises(ParseError, match="not a regular file"):
        A.read_regular_file(str(tmp_path), 1 << 20)
    with pytest.raises(ParseError, match="cannot read"):
        A.read_regular_file(str(tmp_path / "missing.json"), 1 << 20)


@pytest.mark.skipif(sys.platform == "win32", reason="FIFOs and /dev/null are POSIX")
def test_read_regular_file_rejects_fifos_and_devices_without_blocking(tmp_path):
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    with pytest.raises(ParseError, match="not a regular file"):
        A.read_regular_file(str(fifo), 1 << 20)  # opening it would block until a writer appears
    with pytest.raises(ParseError, match="not a regular file"):
        A.read_regular_file(os.devnull, 1 << 20)


def test_write_file_atomic_replaces_the_target(tmp_path):
    target = tmp_path / "out.json"
    target.write_bytes(b"old")
    A.write_file_atomic(str(target), b"new contents")
    assert target.read_bytes() == b"new contents"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["out.json"]


def test_write_file_atomic_never_touches_files_it_did_not_create(tmp_path):
    # The temporary file has a random, exclusively created name: a file that happens to be called
    # "<target>.part" (or a planted one) is neither followed nor overwritten.
    target = tmp_path / "db.json.gz"
    bystander = tmp_path / "db.json.gz.part"
    bystander.write_bytes(b"someone else's file")
    A.write_file_atomic(str(target), b"\x1f\x8bdata")
    assert target.read_bytes() == b"\x1f\x8bdata" and bystander.read_bytes() == b"someone else's file"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["db.json.gz", "db.json.gz.part"]


def test_failed_atomic_write_keeps_the_target_and_names_the_temporary_file(tmp_path, monkeypatch):
    target = tmp_path / "out.json"
    target.write_bytes(b"old")

    def refuse(source, destination):
        raise PermissionError("target is locked")

    monkeypatch.setattr(A.os, "replace", refuse)
    with pytest.raises(OSError, match="target is locked") as failure:
        A.write_file_atomic(str(target), b"new contents")
    assert target.read_bytes() == b"old"  # never half written
    [left] = [p for p in tmp_path.iterdir() if p.name != "out.json"]  # nothing is deleted, not even our own file
    assert left.name.startswith(A.TEMP_PREFIX) and left.name.endswith(A.TEMP_SUFFIX)
    assert left.name in str(failure.value) and left.read_bytes() == b"new contents"


# --------------------------------------------------------------------------- logging and interaction


def test_log_and_ui_probe(monkeypatch):
    A.log("info", "hello")
    A.log("error", "bad")
    assert bn.LOG == [("info", "hello", "Syscall Resolver"), ("error", "bad", "Syscall Resolver")]
    assert A.ui_enabled() is False
    bn.STATE["ui"] = True
    assert A.ui_enabled() is True

    def broken():
        raise RuntimeError("no core")

    monkeypatch.setattr(bn, "core_ui_enabled", broken)
    assert A.ui_enabled() is False
    monkeypatch.delattr(bn, "core_ui_enabled")
    assert A.ui_enabled() is False


def test_prompts():
    bn.queue_response("get_open_filename_input", b"C:\\dlls\\ntdll.dll")
    bn.queue_response("get_open_filename_input", "   ")
    assert A.ask_open_path("pick") == "C:\\dlls\\ntdll.dll"
    assert A.ask_open_path("pick") is None and A.ask_open_path("pick") is None
    bn.queue_response("get_save_filename_input", " out.json.gz ")
    assert A.ask_save_path("save", "json.gz", "db.json.gz") == "out.json.gz"
    assert ("get_save_filename_input", ("save", "json.gz", "db.json.gz")) in bn.PROMPTS
    for answer, expected in ((1, 1), (2, None), (-1, None), ("1", None), (None, None)):
        bn.queue_response("get_choice_input", answer)
        assert A.ask_choice("arch", "title", ["x64", "x86"]) == expected


def test_yes_no_question_and_path_exists(tmp_path):
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.YesButton)
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.NoButton)
    assert A.ask_yes_no("t", "replace?") is True
    assert A.ask_yes_no("t", "replace?") is False
    assert A.ask_yes_no("t", "replace?") is False  # the default OK answer of the fake is not Yes
    assert {m[2:] for m in bn.MESSAGES} == {(bn.MessageBoxButtonSet.YesNoButtonSet, bn.MessageBoxIcon.QuestionIcon)}
    (tmp_path / "there").write_bytes(b"x")
    assert A.path_exists(str(tmp_path / "there")) and not A.path_exists(str(tmp_path / "missing"))


def test_messages_and_reports():
    A.show_message("t", "text", error=True)
    A.show_message("t", "info")
    assert [m[3] for m in bn.MESSAGES] == [bn.MessageBoxIcon.ErrorIcon, bn.MessageBoxIcon.InformationIcon]
    bv = view()
    A.show_report(bv, "title", "# md", "plain")
    A.show_report(None, "title", "# md", "plain")
    assert [(r[0], r[1], r[2], r[3]) for r in bn.REPORTS] == [(bv, "title", "# md", "plain"),
                                                              (None, "title", "# md", "plain")]


def test_read_regular_file_turns_invalid_paths_into_parse_errors():
    # Regression: os.stat raises ValueError (not OSError) for an embedded NUL or a path too long for
    # Windows, which escaped the documented ParseError contract.
    with pytest.raises(ParseError, match="cannot read"):
        A.read_regular_file("a\x00b.json", 1 << 20)


def test_read_regular_file_keeps_its_own_messages(tmp_path):
    # ParseError subclasses ValueError: the invalid-path handler must not re-wrap the size and
    # not-a-regular-file errors raised inside the same try block.
    path = tmp_path / "big.json"
    path.write_bytes(b" " * 100)
    with pytest.raises(ParseError) as info:
        A.read_regular_file(str(path), 0x10)
    assert str(info.value) == "big.json is larger than 0x10 bytes"
    folder = tmp_path / "srt"
    folder.mkdir()
    with pytest.raises(ParseError) as info:
        A.read_regular_file(str(folder), 1 << 20)
    assert str(info.value) == "srt is not a regular file"


# --------------------------------------------------------------------------- unexplained transfer sites


def test_code_instruction_starts_keeps_only_decoded_instruction_starts():
    bv = view()
    bv.add_fake_function(0x1000, 0x1040, instruction_starts=[0x1000, 0x1003, 0x1010, 0x1012])
    bv.add_fake_function(0x1080, 0x10A0)  # no instruction list: every address is a start in the fake
    assert A.code_instruction_starts(bv, [0x1010, 0x1011, 0x1090, 0x10C0, 0x1003]) == [0x1010, 0x1090, 0x1003]
    assert A.code_instruction_starts(bv, []) == []


def test_code_instruction_starts_reports_progress_and_can_be_cancelled(monkeypatch):
    monkeypatch.setattr(A, "APPLY_BATCH", 2)
    bv = view()
    bv.add_fake_function(0x1000, 0x1040)
    addresses = list(range(0x1000, 0x1007))
    done = []
    assert A.code_instruction_starts(bv, addresses, progress=done.append, should_cancel=lambda: False) == addresses
    assert done == [2, 4, 6]
    polls = []

    def cancel_on_second_poll():
        polls.append(1)
        return len(polls) == 2

    assert A.code_instruction_starts(bv, addresses, should_cancel=cancel_on_second_poll) == addresses[:4]


# --------------------------------------------------------------------------- removing annotations


def annotated_view():
    bv = view(data=b"\x90" * 0x200)
    func = bv.add_fake_function(0x1000, 0x1100)
    A.apply_results(bv, [res(0x1000), res(0x1010, names=("NtClose",), ssn=0xF)], rename=False, prototypes=False)
    A.apply_results(bv, [res(0x1180)], rename=False, prototypes=False)  # outside any function: data comment/tag
    func.set_comment_at(0x1010, "my note\n" + func.get_comment_at(0x1010))
    func.set_comment_at(0x1020, "unrelated note")
    func.add_tag(A.TAG_TYPE_NAME, "a user tag of the same type", 0x1020)
    bv.create_tag_type("Bookmarks", "B")
    bv.add_tag(0x1180, "Bookmarks", "[syscall-resolver] looks like ours but another type")
    return bv, func


def test_remove_annotations_removes_only_resolver_lines_and_tags():
    bv, func = annotated_view()
    undo_before = bv.undo_groups
    summary = A.remove_annotations(bv)
    assert (summary.comments, summary.tags, summary.errors, summary.cancelled) == (3, 3, 0, False)
    assert func.comments == {0x1000: "", 0x1010: "my note", 0x1020: "unrelated note"}
    assert bv.comments == {0x1180: ""}
    assert {addr: [t.data for t in tags] for addr, tags in func.address_tags.items()} == {
        0x1020: ["a user tag of the same type"]}
    assert [(addr, tag.type.name) for addr, tag in bv.get_tags()] == [(0x1180, "Bookmarks")]
    assert bv.undo_groups == undo_before + 1
    assert A.remove_annotations(bv) == A.RemoveSummary()  # nothing left to remove


def test_remove_annotations_can_be_cancelled_and_survives_errors(monkeypatch):
    monkeypatch.setattr(A, "APPLY_BATCH", 1)
    bv, func = annotated_view()
    seen = []
    summary = A.remove_annotations(bv, should_cancel=lambda: len(seen) >= 2, progress=seen.append)
    assert summary.cancelled and summary.comments + summary.tags == 2 and seen == [1, 2]

    bv, func = annotated_view()

    def broken(addr, tag, arch=None):
        raise RuntimeError("tag vanished")

    monkeypatch.setattr(func, "remove_user_address_tag", broken)
    summary = A.remove_annotations(bv)
    assert (summary.comments, summary.tags, summary.errors) == (3, 1, 2)
    assert any("could not remove a tag: tag vanished" in text for level, text, _ in bn.LOG if level == "warn")
