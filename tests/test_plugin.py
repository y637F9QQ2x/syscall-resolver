"""End-to-end tests of the plugin commands against the fake Binary Ninja API."""

import functools
from pathlib import Path

import binaryninja as bn
import pytest

from syscall_resolver import plugin
from syscall_resolver.core.errors import ParseError
from syscall_resolver.core.ssn_table import SsnDatabase
from synth import (LAB_NEW, LAB_OLD, NEW_NAME, OLD_NAME, RENUMBERED_SSN, Export, build_pe, lab_database, ntdll_x64,
                   wow64_stub, x64_stub_win10, x86_native_stub)

BASE = 0x140001000
PROTOTYPE = bn.Type("NTSTATUS NtAllocateVirtualMemory(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG)")
RESOLVER = bytes.fromhex("81 38 4c 8b d1 b8 75 10 0f b6 50 05 0f b6 40 04 c1 e2 08 0b c2 c3")


def sample_code():
    code = bytearray(b"\xcc" * 0x180)
    code[0x000:0x020] = x64_stub_win10(0x18)  # NtAllocateVirtualMemory
    code[0x040:0x04B] = bytes.fromhex("4c 8b d1 b8 50 00 00 00 41 ff e3")  # indirect: NtProtectVirtualMemory
    code[0x080:0x08C] = bytes.fromhex("4c 8b d1 8b 05 38 21 00 00 0f 05 c3")  # EAX loaded from memory
    code[0x0C0:0x0C0 + len(RESOLVER)] = RESOLVER
    code[0x100:0x120] = x64_stub_win10(0x777)  # no table defines this SSN
    code[0x140:0x160] = x64_stub_win10(RENUMBERED_SSN)  # name differs between the two lab builds
    return bytes(code)


def sample_view(**kwargs):
    options = dict(start=BASE, filename="/samples/evil.exe",
                   type_libraries=[bn.TypeLibrary("ntdll.dll", {"NtAllocateVirtualMemory": PROTOTYPE})])
    options.update(kwargs)
    bv = bn.BinaryView(sample_code(), **options)
    bv.add_fake_function(BASE, BASE + 0x20)
    bv.add_fake_function(BASE + 0x40, BASE + 0x4B, name="MyProtect", user_name=True)
    return bv


@pytest.fixture(autouse=True)
def fresh_plugin(monkeypatch):
    monkeypatch.setattr(plugin, "_SESSION_DB", SsnDatabase())
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin._register_settings()


@pytest.fixture
def lab_tables(fresh_plugin, monkeypatch):
    """The synthetic two-build SSN database of synth.py, as if the user had loaded it in this session."""
    monkeypatch.setattr(plugin, "_SESSION_DB", lab_database())


def setting(name, value, resource=None):
    settings = bn.Settings()
    kind = settings._schema[f"syscall_resolver.{name}"]["type"]
    setter = {"string": settings.set_string, "number": settings.set_double, "boolean": settings.set_bool,
              "array": settings.set_string_list}[kind]
    setter(f"syscall_resolver.{name}", value, resource)


def logs(level):
    return [text for lvl, text, _logger in bn.LOG if lvl == level]


# --------------------------------------------------------------------------- settings


def test_settings_schema():
    settings = bn.Settings()
    assert bn.Settings._groups == {"syscall_resolver": "Syscall Resolver"}
    expected = {"build": "string", "minConfidence": "number", "executableOnly": "boolean", "addComments": "boolean",
                "addTags": "boolean", "renameFunctions": "boolean", "applyPrototypes": "boolean",
                "showReport": "boolean", "databasePaths": "array"}
    assert settings.keys() == sorted(f"syscall_resolver.{k}" for k in expected)
    for key, kind in expected.items():
        assert settings._schema[f"syscall_resolver.{key}"]["type"] == kind
    defaults = plugin.Options.from_settings()
    assert defaults == plugin.Options("", 0.0, True, True, True, True, True, True, ())


def test_options_read_settings_per_view():
    bv = sample_view()
    setting("build", " 26100 ")
    setting("minConfidence", 0.8)
    setting("addTags", False)
    setting("databasePaths", ["a.json.gz", " "])
    setting("build", "65000.1", bv)
    options = plugin.Options.from_settings(bv)
    assert (options.build, options.min_confidence, options.tags, options.database_paths) == (
        "65000.1", 0.8, False, ("a.json.gz",))
    assert plugin.Options.from_settings().build == "26100"
    setting("minConfidence", 7.0)
    assert plugin.Options.from_settings().min_confidence == 1.0
    setting("minConfidence", -3.0)
    assert plugin.Options.from_settings().min_confidence == 0.0


def test_options_fall_back_to_defaults():
    bn.Settings.reset()  # nothing registered: every lookup fails
    assert plugin.Options.from_settings() == plugin.Options("", 0.0, True, True, True, True, True, True, ())

    class LikeRealBinaryNinja(bn.Settings):
        """Unregistered keys silently read as type defaults instead of raising."""

        def get_bool(self, key, resource=None):
            return bool(self._values.get((key, None), False)) if self.contains(key) else False

    original = bn.Settings
    bn.Settings = LikeRealBinaryNinja
    try:
        assert plugin.Options.from_settings().comments is True  # not the silent False
    finally:
        bn.Settings = original


def test_failed_setting_registration_is_reported(monkeypatch):
    bn.Settings.reset()
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    plugin._register_settings()
    assert "setting syscall_resolver.build could not be registered; its default is used" in logs("warn")


def test_options_survive_odd_setting_values(monkeypatch):
    setting("minConfidence", 0.7)
    monkeypatch.setattr(bn.Settings, "get_double", lambda self, key, resource=None: "not a number")
    assert plugin.Options.from_settings().min_confidence == 0.0

    def broken(self, key, resource=None):
        raise RuntimeError("settings backend unavailable")

    monkeypatch.setattr(bn.Settings, "get_bool", broken)
    options = plugin.Options.from_settings()
    assert (options.comments, options.tags, options.executable_only) == (True, True, True)


# --------------------------------------------------------------------------- scanning


def test_scan_binary_end_to_end(lab_tables):
    bv = sample_view()
    task = plugin.scan_view(bv)
    assert task.completed and task.finished and task.can_cancel
    found = {r.address - BASE: r for r in task.results}
    assert sorted(found) == [0x000, 0x040, 0x080, 0x0C0, 0x100, 0x140]
    assert (found[0].kind, found[0].names, found[0].confidence) == ("direct", ["NtAllocateVirtualMemory"], 0.95)
    assert (found[0x40].kind, found[0x40].names) == ("indirect", ["NtProtectVirtualMemory"])
    assert (found[0x80].kind, found[0xC0].kind) == ("dynamic", "hells_gate")
    assert found[0x100].names == [] and found[0x100].confidence == pytest.approx(0.475)
    assert found[0x140].names == [NEW_NAME, OLD_NAME]  # one build each: alphabetical
    summary = task.summary
    assert (summary.comments, summary.tags, summary.renamed, summary.typed, summary.kept_user_names) == (6, 6, 1, 1, 1)
    stub_function = bv.get_function_at(BASE)
    assert stub_function.name == "NtAllocateVirtualMemory" and stub_function.user_type is PROTOTYPE
    assert bv.get_function_at(BASE + 0x40).name == "MyProtect"
    assert stub_function.comments[BASE].startswith("[syscall-resolver] NtAllocateVirtualMemory (SSN 0x18")
    assert bv.comments[BASE + 0xC0].startswith("[syscall-resolver] Hell's Gate-style SSN resolver")
    assert sorted(bv.all_tags()) == sorted(BASE + off for off in found)
    assert BASE in stub_function.address_tags and BASE + 0xC0 in bv.tags
    [(report_view, title, markdown, plaintext)] = bn.REPORTS
    assert report_view is bv and title == "Syscall Resolver: evil.exe"
    assert "- 6 findings (direct 3, dynamic 1, hells_gate 1, indirect 1); 3 with a resolved name" in markdown
    assert "Build filter: none (2 builds known)" in markdown and plaintext.startswith(title)
    assert plugin.NO_TABLES_NOTE not in markdown
    assert any(text.startswith("Syscall Resolver: evil.exe: 6 findings") for text in logs("info"))
    assert bv.undo_groups == 1


def test_scan_respects_settings(lab_tables):
    bv = sample_view()
    setting("minConfidence", 0.5)
    setting("addComments", False)
    setting("renameFunctions", False)
    setting("applyPrototypes", False)
    setting("showReport", False)
    task = plugin.scan_view(bv)
    assert sorted(r.address - BASE for r in task.results) == [0x000, 0x040, 0x080, 0x0C0]
    assert not bv.comments and not bv.get_function_at(BASE).comments and bn.REPORTS == []
    assert bv.get_function_at(BASE).name == f"sub_{BASE:x}" and bv.get_function_at(BASE).user_type is None
    assert len(bv.all_tags()) == 4


def test_build_filter_and_unknown_build(lab_tables):
    setting("build", "65000.1")
    task = plugin.scan_view(sample_view())
    ambiguous = next(r for r in task.results if r.address == BASE + 0x140)
    assert ambiguous.names == [OLD_NAME] and ambiguous.confidence == 0.95 and ambiguous.builds == [LAB_OLD]
    setting("build", "7601")
    task = plugin.scan_view(sample_view())
    assert any("no SSN table matches build '7601'" in text for text in logs("warn"))
    assert next(r for r in task.results if r.address == BASE).names == ["NtAllocateVirtualMemory"]


def test_executable_only_setting():
    bv = sample_view(segments=[bn.Segment(BASE, BASE + 0x100, bn.SegmentFlag.SegmentReadable),
                               bn.Segment(BASE + 0x100, BASE + 0x180,
                                          bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentExecutable)])
    assert sorted(r.address - BASE for r in plugin.scan_view(bv).results) == [0x100, 0x140]
    setting("executableOnly", False)
    assert len(plugin.scan_view(sample_view()).results) == 6


def test_unknown_architecture_prompts():
    bv = sample_view(arch=None)
    bn.queue_response("get_choice_input", 0)
    task = plugin.scan_view(bv)
    assert task.arch == "x64" and len(task.results) == 6
    assert bn.PROMPTS[-1][0] == "get_choice_input"
    bn.queue_response("get_choice_input", None)
    assert plugin.scan_view(sample_view(arch=None)) is None
    assert "scan skipped: no x64/x86 architecture selected" in logs("warn")


def test_scan_current_function():
    bv = sample_view()
    task = plugin.scan_function(bv, bv.get_function_at(BASE))
    assert [r.address for r in task.results] == [BASE] and task.title == f"Syscall Resolver: sub_{BASE:x}"
    arm = sample_view(arch="aarch64")
    assert plugin.scan_function(arm, arm.get_function_at(BASE)) is None
    assert "scan skipped: the function is not x64/x86 code" in logs("warn")


def test_cancelled_scan_changes_nothing():
    bv = sample_view()
    task = plugin.ScanTask(bv, [(BASE, BASE + 0x180)], "x64", "t")
    task.cancelled = True
    task.start()
    assert not task.completed and not bv.comments and not bv.all_tags()
    assert "scan cancelled; nothing was annotated" in logs("warn")


def test_region_errors_are_skipped_and_crashes_logged(monkeypatch):
    def failing_scan(*args, **kwargs):
        raise ParseError("too many syscall stubs")

    monkeypatch.setattr(plugin, "scan_syscalls", failing_scan)
    task = plugin.scan_view(sample_view())
    assert task.completed and task.results == []
    assert any(text.startswith("skipped 0x180 bytes at 0x140001000: too many") for text in logs("warn"))

    def broken_database(options=None):
        raise RuntimeError("database exploded")

    monkeypatch.setattr(plugin, "current_database", broken_database)
    task = plugin.scan_view(sample_view())
    assert not task.completed and task.finished
    assert any("scan failed" in text and "database exploded" in text for text in logs("error"))


def test_progress_is_reported():
    task = plugin.scan_view(sample_view())
    assert task.progress_history[0] == "Syscall Resolver: scanning"
    assert any(p.startswith("Syscall Resolver: scanning 0x140001000") for p in task.progress_history)
    assert task.progress_history[-1] == "Syscall Resolver: annotating 6 findings"


def test_chunk_edges_do_not_duplicate_findings(lab_tables, monkeypatch):
    # Large ranges are read in overlapping chunks.  Here the second chunk starts inside a stub whose
    # "mov eax, SSN" precedes "mov r10, rcx", so on its own that chunk reads the rest as a dynamic stub.
    chunk, overlap = 0x100, 0x40
    monkeypatch.setattr(plugin.adapter, "iter_regions",
                        functools.partial(plugin.adapter.iter_regions, chunk_size=chunk, overlap=overlap))
    code = bytearray(b"\xcc" * 0x200)
    at = chunk - overlap - 3
    code[at:at + 11] = bytes.fromhex("b8 18 00 00 00 4c 8b d1 0f 05 c3")
    bv = bn.BinaryView(bytes(code), start=BASE)
    task = plugin.scan_view(bv)
    assert bv.reads == [(BASE, chunk), (BASE + chunk - overlap, 0x200 - chunk + overlap)]  # two chunks
    assert [(r.address - BASE, r.kind, r.names) for r in task.results] == [(at, "direct", ["NtAllocateVirtualMemory"])]
    assert sorted(bv.comments) == [BASE + at] and sorted(bv.all_tags()) == [BASE + at]
    # minConfidence applies after the chunks are merged: the truncated duplicate (0.6) must not
    # survive in place of the real stub, whose ambiguous SSN scores 0.9 x 0.5 = 0.45.
    code[at + 1:at + 3] = RENUMBERED_SSN.to_bytes(2, "little")
    setting("minConfidence", 0.5)
    assert plugin.scan_view(bn.BinaryView(bytes(code), start=BASE)).results == []


def test_resolver_cap_overflow_keeps_exact_stubs(lab_tables, monkeypatch):
    # Regression: cheap resolver decoys made the core raise, and the whole region's stubs were dropped silently.
    from syscall_resolver.core import stubs

    monkeypatch.setattr(stubs, "MAX_RESOLVER_CANDIDATES", 3)
    bv = bn.BinaryView(x64_stub_win10(0x18) + b"\x3d\x4c\x8b\xd1\xb8" * 4, start=BASE)
    task = plugin.scan_view(bv)
    assert task.completed
    assert [(r.address, r.kind, r.names) for r in task.results] == [(BASE, "direct", ["NtAllocateVirtualMemory"])]
    assert any(text.startswith("resolver heuristic skipped for 0x34 bytes at 0x140001000: more than 3 resolver")
               for text in logs("warn"))
    markdown = bn.REPORTS[-1][2]
    assert "Not fully scanned: 1 range(s): resolver heuristic skipped" in markdown
    assert any(text.endswith("; 1 range(s) not fully scanned") for text in logs("info"))


def test_scan_stops_collecting_at_the_findings_cap(monkeypatch):
    monkeypatch.setattr(plugin, "MAX_FINDINGS", 2)
    monkeypatch.setattr(plugin.adapter, "iter_regions",
                        functools.partial(plugin.adapter.iter_regions, chunk_size=0x40, overlap=0x20))
    bv = bn.BinaryView(b"".join(x64_stub_win10(0x18 + i) for i in range(12)), start=BASE)
    task = plugin.scan_view(bv)
    assert task.completed and 2 <= len(task.results) < 12
    reads = len(bv.reads)
    assert reads < len(list(plugin.adapter.iter_regions(bv, [(bv.start, bv.end)])))  # stopped early
    assert any(text.startswith("truncated: stopped after") for text in logs("warn"))
    assert "truncated: stopped after" in bn.REPORTS[-1][2]


def test_cancel_is_polled_after_every_region():
    class CancelDuringFirstRegion(plugin.ScanTask):
        def __setattr__(self, name, value):
            super().__setattr__(name, value)
            if name == "progress" and str(value).startswith("Syscall Resolver: scanning 0x"):
                self.cancelled = True  # as if the user pressed Cancel while the first region is scanned

    bv = bn.BinaryView(b"\x00" * (3 << 20), start=BASE)
    task = CancelDuringFirstRegion(bv, [(bv.start, bv.end)], "x64", "t")
    task.start()
    assert bv.reads == [(BASE, plugin.adapter.CHUNK_SIZE)]  # the next region was never read
    assert not task.completed and not bv.comments and not bv.all_tags() and bv.undo_groups == 0
    assert "scan cancelled; nothing was annotated" in logs("warn")


def test_annotation_can_be_cancelled(monkeypatch):
    class CancelWhileAnnotating(plugin.ScanTask):
        def __setattr__(self, name, value):
            super().__setattr__(name, value)
            if name == "progress" and str(value).startswith("Syscall Resolver: annotating 1/"):
                self.cancelled = True

    monkeypatch.setattr(plugin.adapter, "APPLY_BATCH", 1)
    bv = sample_view()
    task = CancelWhileAnnotating(bv, [(bv.start, bv.end)], "x64", "t")
    task.start()
    assert not task.completed and task.summary.cancelled and len(task.results) == 6
    assert len(bv.all_tags()) == 1 and bv.undo_groups == 1 and bn.REPORTS == []
    assert "annotation cancelled after 1 of 6 findings; one undo step reverts them" in logs("warn")


def hooked_stub_array():
    """6,144 32-byte stubs: isolated hooked slots, and a run of 600 hooked slots across an SSN jump of 0x100
    where walks from both sides overlap with different numbers (those slots are rejected)."""
    slots = 6144
    code = bytearray()
    for i in range(slots):
        code += x64_stub_win10(i if i < 1900 else i + 0x100)
    hooked = set(range(1900, 2500)) | set(range(5100, 5160, 7)) | {700, 3333, 4000}
    for i in hooked:
        code[i * 32:i * 32 + 5] = b"\xe9" + (0x1000).to_bytes(4, "little")
    return bytes(code)


def test_findings_do_not_depend_on_chunk_boundaries(monkeypatch):
    for option in ("addComments", "addTags", "renameFunctions", "applyPrototypes", "showReport"):
        setting(option, False)
    code = hooked_stub_array()

    def scan(pad):
        bv = bn.BinaryView(b"\xcc" * pad + code, start=BASE)
        task = plugin.ScanTask(bv, [(bv.start, bv.end)], "x64", "t")
        task.start()
        return [(r.address - BASE - pad, r.kind, r.ssn, r.confidence) for r in task.results]

    single = scan(0)  # one region
    found = {offset: (kind, ssn) for offset, kind, ssn, _confidence in single}
    assert found[700 * 32] == ("hooked", 700) and found[1900 * 32] == ("hooked", 1900)
    assert found[2499 * 32] == ("hooked", 2499 + 0x100) and 2000 * 32 not in found  # conflicting walks
    assert len([k for k, _ssn in found.values() if k == "hooked"]) == 88 + 88 + 9 + 3
    monkeypatch.setattr(plugin.adapter, "iter_regions",
                        functools.partial(plugin.adapter.iter_regions, chunk_size=0x18000, overlap=0x10000))
    for pad in (0, 0x800, 0x1000, 0x2345, 0x3000, 0x7FFF):
        assert scan(pad) == single, hex(pad)


# --------------------------------------------------------------------------- SSN tables


def custom_ntdll():
    return ntdll_x64([(0, "AccessCheck"), (1, "Close"), (0x1F0, "TestOnlyCall")], version=(10, 0, 65000, 1))


def test_build_table_from_view_then_resolve_with_it():
    raw = bn.BinaryView(custom_ntdll().data, start=0, view_type="Raw")
    dll_view = bn.BinaryView(b"\x00" * 16, start=0x180000000, parent_view=raw)
    task = plugin.build_table_from_view(dll_view)
    assert task.table.build_id == "10.0.65000.1-x64" and task.table.ssns[0x1F0] == "NtTestOnlyCall"
    assert plugin.session_database().builds() == ["10.0.65000.1-x64"]
    assert any(text.startswith("added ntdll.dll 10.0.65000.1: 3 SSNs") for text in logs("info"))
    code = bn.BinaryView(x64_stub_win10(0x1F0), start=0x1000)
    [result] = plugin.scan_view(code).results
    assert result.names == ["NtTestOnlyCall"] and result.builds == ["10.0.65000.1-x64"]


def test_build_table_failures_are_reported():
    plugin.build_table_from_view(bn.BinaryView(b"not a pe file" * 10, start=0, view_type="Raw"))
    assert any(text.startswith("cannot build an SSN table from this view: not a PE file") for text in logs("error"))
    no_syscalls = build_pe([Export("DllMain", code=b"\xc3")], dll_name="user32.dll")
    plugin.build_table_from_view(bn.BinaryView(no_syscalls.data, start=0))
    assert any("no system-call stubs or Zw* exports were found" in text for text in logs("error"))


def test_build_table_unexpected_errors_are_logged(monkeypatch):
    def explode(bv, limit=0):
        raise RuntimeError("raw view vanished")

    monkeypatch.setattr(plugin.adapter, "raw_file_bytes", explode)
    task = plugin.build_table_from_view(bn.BinaryView(b"", start=0))
    assert task.table is None and any("raw view vanished" in text for text in logs("error"))


def test_load_table_from_dll_and_database_files(tmp_path):
    dll = tmp_path / "ntdll.dll"
    dll.write_bytes(custom_ntdll().data)
    bn.queue_response("get_open_filename_input", str(dll))
    task = plugin.load_table_command(None)
    assert task.can_cancel and task.finished
    description = task.description
    assert description.startswith("ntdll.dll 10.0.65000.1: 3 SSNs as build 10.0.65000.1-x64 (x64 numbering")
    other = SsnDatabase()
    other.add_table("lab-build-x64", {5: "NtLabOnly"}, source="lab")
    db_file = tmp_path / "lab.json.gz"
    db_file.write_bytes(other.to_gzip_bytes())
    bn.queue_response("get_open_filename_input", str(db_file))
    assert plugin.load_table_command(None).description == "lab.json.gz: 1 builds, 1 SSNs"
    assert plugin.session_database().builds() == ["10.0.65000.1-x64", "lab-build-x64"]
    assert plugin.load_table_command(None) is None  # dialog cancelled
    assert [p.split(" ")[2] for p in task.progress_history[1:]] == ["reading", "parsing", "merging"]


def test_load_table_errors(tmp_path, monkeypatch):
    junk = tmp_path / "junk.bin"
    junk.write_bytes(b"\x00" * 64)
    bn.queue_response("get_open_filename_input", str(junk))
    assert plugin.load_table_command(None).description is None
    assert any(text.startswith(f"cannot load {junk}") for text in logs("error")) and bn.MESSAGES == []
    bn.STATE["ui"] = True
    bn.queue_response("get_open_filename_input", str(tmp_path / "missing.dll"))
    assert plugin.load_table_command(None).description is None
    assert bn.MESSAGES and bn.MESSAGES[-1][3] == bn.MessageBoxIcon.ErrorIcon
    big = tmp_path / "big.dll"
    big.write_bytes(b"MZ" + b"\x00" * 100)
    monkeypatch.setattr(plugin, "MAX_INPUT_FILE", 10)
    with pytest.raises(ValueError, match="larger than"):
        plugin.load_table_file(str(big))
    monkeypatch.setattr(plugin, "MAX_INPUT_FILE", 1 << 20)
    no_syscalls = tmp_path / "user32.dll"
    no_syscalls.write_bytes(build_pe([Export("DllMain", code=b"\xc3")]).data)
    with pytest.raises(ValueError, match="no system-call stubs"):
        plugin.load_table_file(str(no_syscalls))


def test_description_mentions_mismatches_and_conflicts():
    exports = []
    for ssn, name in [(2, "A"), (1, "B"), (0, "C")]:
        exports.append(Export("Nt" + name, code=x64_stub_win10(ssn)))
        exports.append(Export("Zw" + name, alias_of="Nt" + name))
    exports.append(Export("NtD", code=x64_stub_win10(2)))
    table = plugin.analyze_syscall_dll(build_pe(exports).data)
    text = plugin._describe_table(table)
    assert "2 stub/sorted-Zw mismatches" in text and "1 duplicate-SSN conflicts" in text
    assert "(no version resource)" in text
    only_mismatches = plugin.analyze_syscall_dll(build_pe(exports[:-1]).data)
    text = plugin._describe_table(only_mismatches)
    assert "2 stub/sorted-Zw mismatches" in text and "conflicts" not in text
    clean = plugin._describe_table(plugin.analyze_syscall_dll(ntdll_x64([(0, "A"), (1, "B")]).data))
    assert clean == "ntdll.dll 10.0.26100.1: 2 SSNs as build 10.0.26100.1-x64 (x64 numbering, method stubs)"


def test_description_and_log_report_skipped_names_and_capped_version_scan():
    decoy = b"\xbd\x04\xef\xfe" + b"\x00" * 12
    exports = [Export("NtGood", code=x64_stub_win10(5)), Export("NtFoo@8", code=x64_stub_win10(6)),
               Export("DllMain", code=decoy * (plugin.MAX_VERSION_CANDIDATES + 1))]
    table = plugin.analyze_syscall_dll(build_pe(exports).data)
    text = plugin._describe_table(table)
    assert "(version scan capped)" in text and "(no version resource)" not in text
    assert "1 export names skipped" in text and "'NtFoo@8'" in text
    assert "version resource scan capped after 4096 signature hits" in text
    plugin.add_dll_table(table)
    warnings = [message for level, message, _logger in bn.LOG if level == "warn"]
    assert any("1 export names skipped" in m for m in warnings)
    assert any("version resource scan capped" in m for m in warnings)
    assert dict(plugin.session_database()[table.build_id]) == {5: "NtGood"}


def test_session_snapshots_are_thread_safe():
    import threading

    errors = []

    def writer(start):
        try:
            for i in range(start, start + 150):
                plugin._add_session_table(f"stress-{i}-x64", {1: f"NtStress{i}"}, arch="x64", source="t")
        except Exception as exc:  # pragma: no cover - only on failure
            errors.append(exc)

    def reader():
        try:
            for _ in range(30):
                plugin.current_database()
        except Exception as exc:  # pragma: no cover - only on failure
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(n * 1000,)) for n in range(3)] + [threading.Thread(target=reader)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == [] and len(plugin.session_database()) == 450
    snapshot = plugin.session_database()
    snapshot.add_table("not-in-session", {1: "NtA"})
    assert "not-in-session" not in plugin.session_database()


def test_export_and_show_database(tmp_path):
    plugin._add_session_table("lab-build-x64", {5: "NtLabOnly"}, arch="x64", source="")
    bn.queue_response("get_save_filename_input", str(tmp_path / "export"))
    task = plugin.export_database_command(None)
    assert task.can_cancel and task.finished
    path = task.path
    assert path == str(tmp_path / "export") + ".json.gz"
    exported = SsnDatabase.from_bytes(Path(path).read_bytes())
    assert exported == plugin.session_database() and exported.builds() == ["lab-build-x64"]
    bn.queue_response("get_save_filename_input", str(tmp_path / "plain.json"))
    assert plugin.export_database_command(None).path.endswith("plain.json")
    assert plugin.export_database_command(None) is None
    bv = sample_view()
    show = plugin.show_database_command(bv)
    assert show.can_cancel
    text = show.text
    assert text.startswith("# SSN database") and "| lab-build-x64 | x64 | 1 | - |" in text
    assert bn.REPORTS[-1][:2] == (bv, "Syscall Resolver: SSN database")


def test_export_file_name_checks_ignore_case(tmp_path):
    bn.queue_response("get_save_filename_input", str(tmp_path / "DB.JSON"))
    assert plugin.export_database_command(None).path == str(tmp_path / "DB.JSON")
    assert (tmp_path / "DB.JSON").read_bytes()[:1] == b"{"  # plain JSON
    bn.queue_response("get_save_filename_input", str(tmp_path / "db.GZ"))
    assert plugin.export_database_command(None).path == str(tmp_path / "db.GZ")
    assert (tmp_path / "db.GZ").read_bytes()[:2] == b"\x1f\x8b"  # gzip
    assert sorted(p.name for p in tmp_path.iterdir()) == ["DB.JSON", "db.GZ"]


def test_failed_export_keeps_the_existing_file(tmp_path, monkeypatch):
    target = tmp_path / "db.json.gz"
    target.write_bytes(b"previous export")

    def broken(self):
        raise ValueError("serializer exploded")

    monkeypatch.setattr(SsnDatabase, "to_gzip_bytes", broken)
    bn.queue_response("get_save_filename_input", str(target))
    task = plugin.export_database_command(None)
    assert task.path is None and target.read_bytes() == b"previous export"
    assert any(text.startswith(f"cannot export the SSN database to {target}: serializer exploded")
               for text in logs("error"))


def test_command_tasks_can_be_cancelled(tmp_path):
    other = SsnDatabase()
    other.add_table("lab-build-x64", {5: "NtLabOnly"})
    db_file = tmp_path / "lab.json"
    db_file.write_bytes(other.to_json_bytes())
    load = plugin.LoadTableTask(str(db_file))
    assert load.can_cancel
    load.cancelled = True
    load.start()
    assert load.description is None and plugin.session_database().builds() == []
    export = plugin.ExportDatabaseTask(None, str(tmp_path / "out.json"))
    export.cancelled = True
    export.start()
    assert export.path is None and not (tmp_path / "out.json").exists()
    show = plugin.ShowDatabaseTask(None)
    show.cancelled = True
    show.start()
    assert show.text is None and bn.REPORTS == []
    assert len([t for t in logs("warn") if "cancelled; nothing was changed" in t]) == 3
    build = plugin.BuildTableTask(bn.BinaryView(custom_ntdll().data, start=0))
    assert build.can_cancel
    build.cancelled = True
    build.start()
    assert build.table is None and plugin.session_database().builds() == []


def test_failed_database_load_leaves_the_session_unchanged(tmp_path):
    plugin._add_session_table("b-x64", {1: "NtB"}, arch="wow64", source="")
    before = plugin.session_database().builds()
    other = SsnDatabase()
    other.add_table("a-x64", {1: "NtA"})  # merged first
    other.add_table("b-x64", {2: "NtC"})  # then rejected: "b-x64" is already a wow64 build
    db_file = tmp_path / "two.json"
    db_file.write_bytes(other.to_json_bytes())
    bn.queue_response("get_open_filename_input", str(db_file))
    assert plugin.load_table_command(None).description is None  # the error is reported
    assert any(text.startswith(f"cannot load {db_file}") and "already registered with arch 'wow64'" in text
               for text in logs("error"))
    assert plugin.session_database().builds() == before == ["b-x64"]


def test_database_paths_setting(tmp_path):
    extra = SsnDatabase()
    extra.add_table("extra-build-x64", {0x777: "NtFromExtraFile"})
    (tmp_path / "extra.json").write_bytes(extra.to_json_bytes())
    setting("databasePaths", [str(tmp_path / "extra.json"), str(tmp_path / "missing.json.gz")])
    task = plugin.scan_view(sample_view())
    assert next(r for r in task.results if r.address == BASE + 0x100).names == ["NtFromExtraFile"]
    assert any(text.startswith("skipping SSN database") and "missing.json.gz" in text for text in logs("warn"))


def test_builds_that_cannot_be_merged_are_skipped(tmp_path):
    # Regression: one build id reused with another numbering made every scan and database command fail.
    (tmp_path / "lab.json").write_bytes(lab_database().to_json_bytes())
    extra = SsnDatabase()
    extra.add_table(LAB_NEW, {0x777: "NtMislabelled"}, arch="wow64")
    extra.add_table("extra-build-x64", {0x777: "NtFromExtraFile"})
    (tmp_path / "extra.json").write_bytes(extra.to_json_bytes())
    setting("databasePaths", [str(tmp_path / "lab.json"), str(tmp_path / "extra.json")])
    plugin._add_session_table(LAB_OLD, {0x778: "NtSessionOnly"}, arch="x86", source="")
    task = plugin.scan_view(sample_view())
    assert task.completed and len(task.results) == 6
    assert next(r for r in task.results if r.address == BASE + 0x100).names == ["NtFromExtraFile"]
    warnings = logs("warn")
    assert any(text.startswith(f"skipping build {LAB_NEW} from ") and "extra.json" in text
               and "already registered with arch 'x64'" in text for text in warnings)
    assert any(text.startswith(f"skipping build {LAB_OLD} from this session") for text in warnings)
    database = plugin.current_database(plugin.Options.from_settings())
    assert database.info(LAB_NEW).arch == "x64" and "extra-build-x64" in database
    assert plugin.show_database_command(None).text.startswith("# SSN database")


def test_without_ssn_tables_findings_are_unnamed_and_the_report_says_how_to_add_tables(tmp_path):
    # No SSN table ships with the plugin: until the user adds one, SSNs are reported without names.
    assert len(plugin.current_database()) == 0
    task = plugin.scan_view(sample_view())
    assert task.completed and len(task.results) == 6 and all(r.names == [] for r in task.results)
    assert next(r for r in task.results if r.address == BASE).confidence == pytest.approx(0.95 * 0.5)
    markdown = bn.REPORTS[-1][2]
    assert "Build filter: none (0 builds known)" in markdown and plugin.NO_TABLES_NOTE in markdown
    assert "Load SSN Table From File..." in plugin.NO_TABLES_NOTE and plugin.NO_TABLES_NOTE in logs("info")
    bn.queue_response("get_save_filename_input", str(tmp_path / "empty.json"))
    exported = plugin.export_database_command(None).path
    assert SsnDatabase.from_bytes(Path(exported).read_bytes()) == SsnDatabase()
    assert plugin.show_database_command(None).text.split() == "# SSN database 0 builds, 0 entries.".split()


def test_export_dialog_gets_a_file_filter(tmp_path):
    bn.queue_response("get_save_filename_input", str(tmp_path / "db"))
    assert plugin.export_database_command(None).path == str(tmp_path / "db") + ".json.gz"
    [(_function, (_prompt, ext, default_name))] = [p for p in bn.PROMPTS if p[0] == "get_save_filename_input"]
    # Binary Ninja passes this to a Qt file dialog: a bare "json.gz" would only match a file of that name.
    assert ext == plugin.EXPORT_FILTER == "SSN database (*.json.gz *.json)"
    assert default_name == "ssn-database.json.gz"


def test_export_asks_before_replacing_the_file_the_suffix_names(tmp_path):
    # Regression (issue #1): typing "notes" wrote notes.json.gz, and the .json.gz suffix was appended after
    # the save dialog's overwrite check, so an existing notes.json.gz was replaced without a prompt.
    plugin._add_session_table("lab-build-x64", {5: "NtLabOnly"}, arch="x64", source="")
    victim = tmp_path / "notes.json.gz"
    victim.write_bytes(b"important unrelated data")
    selected = str(tmp_path / "notes")
    bn.queue_response("get_save_filename_input", selected)
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.NoButton)
    assert plugin.export_database_command(None) is None
    assert victim.read_bytes() == b"important unrelated data"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["notes.json.gz"]
    [(title, text, buttons, icon)] = bn.MESSAGES
    assert (title, text) == ("Syscall Resolver", f"{victim} already exists. Replace it?")
    assert (buttons, icon) == (bn.MessageBoxButtonSet.YesNoButtonSet, bn.MessageBoxIcon.QuestionIcon)
    assert any(text == f"export cancelled: {victim} already exists and was kept" for text in logs("info"))
    # Closing the box without answering Yes keeps the file as well.
    bn.queue_response("get_save_filename_input", selected)
    assert plugin.export_database_command(None) is None and victim.read_bytes() == b"important unrelated data"
    # Answering Yes replaces it.
    bn.queue_response("get_save_filename_input", selected)
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.YesButton)
    task = plugin.export_database_command(None)
    assert task.path == str(victim) and SsnDatabase.from_bytes(victim.read_bytes()) == plugin.session_database()
    assert len(bn.MESSAGES) == 3
    # No question when the dialog returned the final name itself (its own overwrite check covered it)
    # or when nothing has the final name yet.
    bn.queue_response("get_save_filename_input", str(victim))
    assert plugin.export_database_command(None).path == str(victim)
    bn.queue_response("get_save_filename_input", str(tmp_path / "fresh"))
    assert plugin.export_database_command(None).path == str(tmp_path / "fresh.json.gz")
    assert len(bn.MESSAGES) == 3


# --------------------------------------------------------------------------- command plumbing


def test_safe_wrappers():
    def broken(bv):
        raise RuntimeError("kaboom")

    wrapped = plugin._safe(broken)
    assert wrapped(None) is None and wrapped.__name__ == "broken"
    assert any(text.startswith("broken failed: kaboom") for text in logs("error")) and bn.MESSAGES == []
    bn.STATE["ui"] = True
    wrapped(None)
    assert bn.MESSAGES[-1][:2] == ("Syscall Resolver", "kaboom")

    def bad_check(bv):
        raise AttributeError("no arch")

    assert plugin._safe_check(bad_check)(object()) is False
    assert plugin._safe_check(lambda bv: 1)(object()) is True


def test_validity_checks_never_raise():
    x64 = sample_view()
    arm = sample_view(arch="aarch64")
    unknown = sample_view(arch=None)
    func = x64.get_function_at(BASE)
    for method, _name, _description, _action, check in plugin.COMMANDS:
        wrapped = plugin._safe_check(check)
        if method == "register_for_function":
            assert wrapped(None, None) is False and wrapped(x64, None) is False
            assert wrapped(x64, func) is True and wrapped(arm, arm.get_function_at(BASE)) is False
        else:
            assert wrapped(None) is False and wrapped(x64) is True
    assert plugin._can_scan_view(arm) is False and plugin._can_scan_view(unknown) is True


def test_database_path_with_an_embedded_nul_is_skipped(tmp_path):
    # Regression: one invalid databasePaths entry raised ValueError and aborted every scan.
    extra = SsnDatabase()
    extra.add_table("extra-build-x64", {0x777: "NtFromExtraFile"})
    (tmp_path / "extra.json").write_bytes(extra.to_json_bytes())
    setting("databasePaths", ["bad\x00name.json", str(tmp_path / "extra.json")])
    task = plugin.scan_view(sample_view())
    assert task.completed
    assert next(r for r in task.results if r.address == BASE + 0x100).names == ["NtFromExtraFile"]
    assert any(text.startswith("skipping SSN database bad") for text in logs("warn"))


def test_min_confidence_documentation_matches_the_computation():
    # The agreement divides by the selected builds that DEFINE the SSN, not by every known build.
    description = dict(plugin.SETTINGS)["minConfidence"]["description"]
    assert "known builds" not in description
    assert "selected builds that define this SSN" in description
    readme = " ".join((Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8").split())
    assert "the share of the selected builds that define this SSN and agree on the first name" in readme


# --------------------------------------------------------------------------- additions after 1.0.5


def report_lines():
    return bn.REPORTS[-1][2].splitlines()


def test_report_counts_findings_hidden_by_min_confidence(lab_tables):
    setting("minConfidence", 0.5)
    task = plugin.scan_view(sample_view())
    assert len(task.results) == 4
    assert "- Hidden below the minimum confidence 0.50: 2 finding(s)" in report_lines()
    assert "Hidden below the minimum confidence 0.50: 2 finding(s)" in logs("info")
    setting("minConfidence", 0.0)
    plugin.scan_view(sample_view())
    assert not any("Hidden below" in line for line in report_lines())


def test_report_names_a_numbering_that_no_selected_table_has():
    plugin._add_session_table("10.0.2600.1-x86", {0x18: "NtX86Only"}, arch="x86", source="ntdll.dll")
    plugin.scan_view(sample_view())
    note = ("No selected SSN table has the x64 numbering, so 4 finding(s) that need it have no name and carry "
            "the 0.5 no-name factor in their confidence")
    assert f"- {note}" in report_lines() and note in logs("info")
    assert plugin.NO_TABLES_NOTE not in bn.REPORTS[-1][2]
    wow = bn.BinaryView(wow64_stub(0x18), start=0x1000, arch="x86")
    plugin.scan_view(wow)
    assert any(line.startswith("- No selected SSN table has the wow64 or x64 numbering, so 1 finding(s)")
               for line in report_lines())
    native = bn.BinaryView(x86_native_stub(0x18), start=0x1000, arch="x86")
    [result] = plugin.scan_view(native).results
    assert result.names == ["NtX86Only"] and not any("No selected SSN table" in line for line in report_lines())


def test_numbering_note_respects_the_build_filter(lab_tables):
    plugin._add_session_table("10.0.2600.1-x86", {0x18: "NtX86Only"}, arch="x86", source="ntdll.dll")
    setting("build", "2600")
    plugin.scan_view(sample_view())
    assert any(line.startswith("- No selected SSN table has the x64 numbering") for line in report_lines())
    setting("build", "")
    plugin.scan_view(sample_view())
    assert not any("No selected SSN table" in line for line in report_lines())
    setting("build", "7601")  # unknown filter: all builds are used, as for the scan itself
    plugin.scan_view(sample_view())
    assert not any("No selected SSN table" in line for line in report_lines())


def test_truncated_scan_reports_at_least(monkeypatch):
    monkeypatch.setattr(plugin, "MAX_FINDINGS", 2)
    monkeypatch.setattr(plugin.adapter, "iter_regions",
                        functools.partial(plugin.adapter.iter_regions, chunk_size=0x40, overlap=0x20))
    bv = bn.BinaryView(b"".join(x64_stub_win10(0x18 + i) for i in range(12)), start=BASE)
    task = plugin.scan_view(bv)
    assert any(line.startswith(f"- at least {len(task.results)} findings (direct") for line in report_lines())
    assert f"at least {len(task.results)} findings (direct" in bn.REPORTS[-1][3]
    assert any(text.startswith(f"Syscall Resolver: sample.exe: at least {len(task.results)} findings")
               for text in logs("info"))


def gadget_view(**kwargs):
    code = bytearray(b"\xcc" * 0x200)
    code[0x000:0x020] = x64_stub_win10(0x18)
    code[0x100:0x103] = b"\x0f\x05\xc3"  # a shared gadget that no stub in the view jumps to
    code[0x180:0x182] = b"\xcd\x2e"
    bv = bn.BinaryView(bytes(code), start=BASE, **kwargs)
    bv.add_fake_function(BASE, BASE + 0x20)
    bv.add_fake_function(BASE + 0x100, BASE + 0x110, instruction_starts=[BASE + 0x100, BASE + 0x102])
    bv.add_fake_function(BASE + 0x17F, BASE + 0x190, instruction_starts=[BASE + 0x17F])  # CD 2E inside an instruction
    return bv


def test_report_lists_syscall_instructions_that_no_finding_explains():
    task = plugin.scan_view(gadget_view())
    assert [r.address for r in task.results] == [BASE] and task.unattributed_sites == [BASE + 0x100]
    line = ("syscall / int 2Eh instructions that no finding explains (gadgets, helpers or unrecognised stub "
            f"shapes): 1 at {BASE + 0x100:#x}")
    assert f"- {line}" in report_lines() and line in logs("info")
    plain = sample_view()
    assert plugin.scan_view(plain).unattributed_sites == []
    assert not any("no finding explains" in line for line in report_lines())


def test_unexplained_site_list_is_capped(monkeypatch):
    monkeypatch.setattr(plugin, "_REPORTED_SITES", 2)
    code = bytearray(b"\xcc" * 0x400)
    for k in range(4):
        code[0x100 * k:0x100 * k + 3] = b"\x0f\x05\xc3"
    bv = bn.BinaryView(bytes(code), start=BASE)
    bv.add_fake_function(BASE, BASE + 0x400)
    task = plugin.scan_view(bv)
    assert task.unattributed_sites == [BASE + 0x100 * k for k in range(4)]
    assert any(line.endswith(f"4 at {BASE:#x}, {BASE + 0x100:#x} (first 2 listed)") for line in report_lines())
    monkeypatch.setattr(plugin, "MAX_TRANSFER_SITES_PER_REGION", 3)
    task = plugin.scan_view(bv)
    assert len(task.unattributed_sites) == 3
    assert any("no finding explains" in line and ": at least 3 at " in line for line in report_lines())
    assert any(text.startswith("the search for syscall / int 2Eh instructions stopped after 3 byte matches")
               for text in logs("warn"))
    monkeypatch.setattr(plugin, "MAX_TRANSFER_SITES_PER_REGION", 0)
    plugin.scan_view(bv)
    assert any(line.endswith("(gadgets, helpers or unrecognised stub shapes): 0 found at instruction starts; the "
                             "search stopped early in 1 region(s), so more may exist") for line in report_lines())
    assert not any("at least 0" in line for line in report_lines())


def test_unexplained_sites_are_capped_over_the_whole_scan(monkeypatch):
    code = bytearray(b"\xcc" * 0x400)
    for k in range(4):
        code[0x100 * k:0x100 * k + 3] = b"\x0f\x05\xc3"
    bv = bn.BinaryView(bytes(code), start=BASE)
    bv.add_fake_function(BASE, BASE + 0x400)
    monkeypatch.setattr(plugin.adapter, "iter_regions",
                        functools.partial(plugin.adapter.iter_regions, chunk_size=0x100, overlap=0x40))
    checked = []
    real = plugin.adapter.code_instruction_starts
    monkeypatch.setattr(plugin.adapter, "code_instruction_starts",
                        lambda view, addresses, **kw: checked.append(list(addresses)) or real(view, addresses, **kw))
    monkeypatch.setattr(plugin, "MAX_TRANSFER_SITES_TOTAL", 2)
    task = plugin.scan_view(bv)
    assert checked == [[BASE, BASE + 0x100]] and task.unattributed_sites == [BASE, BASE + 0x100]
    assert any("no finding explains" in line and ": at least 2 at " in line for line in report_lines())
    assert any("byte matches that no finding explains in a region (or 2 in the whole scan) in 2 region(s)" in text
               for text in logs("warn"))


def test_cancelling_while_unexplained_sites_are_checked(monkeypatch):
    code = bytearray(b"\xcc" * 0x400)
    for k in range(4):
        code[0x100 * k:0x100 * k + 3] = b"\x0f\x05\xc3"
    bv = bn.BinaryView(bytes(code), start=BASE)
    bv.add_fake_function(BASE, BASE + 0x400)
    monkeypatch.setattr(plugin.adapter, "APPLY_BATCH", 2)
    task = plugin.ScanTask(bv, [(BASE, BASE + 0x400)], "x64", "t")
    seen = []

    def check(view, addresses, *, should_cancel, progress):
        seen.append(task.progress)
        progress(2)
        seen.append(task.progress)
        task.cancel()
        assert should_cancel()
        return []

    monkeypatch.setattr(plugin.adapter, "code_instruction_starts", check)
    task.run()
    assert seen == ["Syscall Resolver: checking 4 syscall / int 2Eh sites",
                    "Syscall Resolver: checking syscall / int 2Eh sites 2/4"]
    assert not task.completed and task.summary is None and bv.comments == {}
    assert "scan cancelled; nothing was annotated" in logs("warn")


def test_unexplained_sites_on_x86_and_across_chunks(monkeypatch):
    code = bytearray(b"\xcc" * 0x200)
    code[0x10:0x12] = b"\x0f\x34"
    bv = bn.BinaryView(bytes(code), start=BASE, arch="x86")
    bv.add_fake_function(BASE, BASE + 0x200)
    plugin.scan_view(bv)
    assert any(line.startswith("- sysenter / int 2Eh instructions that no finding explains") and
               line.endswith(f": 1 at {BASE + 0x10:#x}") for line in report_lines())
    monkeypatch.setattr(plugin.adapter, "iter_regions",
                        functools.partial(plugin.adapter.iter_regions, chunk_size=0x80, overlap=0x40))
    assert plugin.scan_view(bv).unattributed_sites == [BASE + 0x10]  # owned once although read twice


def test_remove_table_from_session():
    assert plugin.remove_table_command(None) is None
    assert "no SSN table was added in this session; nothing to remove" in logs("info") and bn.MESSAGES == []
    bn.STATE["ui"] = True
    assert plugin.remove_table_command(None) is None
    assert bn.MESSAGES[-1][1] == "No SSN table was added in this session."
    plugin._add_session_table("10.0.1.1-x64", {1: "NtA"}, arch="x64", source="ntdll.dll")
    plugin._add_session_table("10.0.1.2-x64", {1: "NtB"}, arch="x64", source="ntdll.dll")
    bn.queue_response("get_choice_input", None)
    assert plugin.remove_table_command(None) is None  # dialog cancelled
    assert bn.PROMPTS[-1] == ("get_choice_input", ("SSN table to remove from this session", "Syscall Resolver",
                                                   ["10.0.1.1-x64", "10.0.1.2-x64"]))
    bn.queue_response("get_choice_input", 1)
    task = plugin.remove_table_command(None)
    assert task.removed and task.can_cancel and plugin.session_database().builds() == ["10.0.1.1-x64"]
    assert "removed build 10.0.1.2-x64 from this session; 1 session build(s) remain" in logs("info")
    gone = plugin.RemoveTableTask("10.0.1.2-x64")
    gone.start()
    assert not gone.removed and any("is not a table of this session" in text for text in logs("error"))
    assert plugin.session_database().builds() == ["10.0.1.1-x64"]


def test_remove_annotations_command(lab_tables):
    bv = sample_view()
    plugin.scan_view(bv)
    func = bv.get_function_at(BASE)
    func.set_comment_at(BASE, "keep me\n" + func.get_comment_at(BASE))
    undo_before = bv.undo_groups
    task = plugin.remove_annotations_command(bv)
    assert task.can_cancel and task.finished
    assert (task.summary.comments, task.summary.tags, task.summary.errors) == (6, 6, 0)
    assert func.comments[BASE] == "keep me" and not bv.all_tags()
    assert all(not text for text in bv.comments.values())
    assert func.name == "NtAllocateVirtualMemory" and func.user_type is PROTOTYPE  # left alone
    assert bv.undo_groups == undo_before + 1
    assert any(text.startswith("removed 6 comment(s) and 6 tag(s) of Syscall Resolver; 0 errors")
               for text in logs("info"))


def test_remove_annotations_can_be_cancelled(lab_tables, monkeypatch):
    class CancelAfterFirstBatch(plugin.RemoveAnnotationsTask):
        def __setattr__(self, name, value):
            super().__setattr__(name, value)
            if name == "progress" and "removing annotations (" in str(value):
                self.cancelled = True

    monkeypatch.setattr(plugin.adapter, "APPLY_BATCH", 2)
    bv = sample_view()
    plugin.scan_view(bv)
    task = CancelAfterFirstBatch(bv)
    task.start()
    assert task.summary.cancelled and task.summary.comments + task.summary.tags == 2
    assert any(text.startswith("removing annotations cancelled after") for text in logs("warn"))


def test_build_table_from_a_memory_dumped_dll():
    exports = [Export("NtA", code=x64_stub_win10(5)), Export("ZwA", alias_of="NtA"),
               Export("NtB", code=x64_stub_win10(6)), Export("ZwB", alias_of="NtB")]
    dumped = build_pe(exports, mapped=True, file_version=(10, 0, 65001, 3))
    task = plugin.build_table_from_view(bn.BinaryView(dumped.data, start=0, view_type="Raw"))
    assert task.table is not None and dict(task.table.ssns) == {5: "NtA", 6: "NtB"}
    assert task.table.build_id == "10.0.65001.3-x64"
    assert "ntdll.dll: read as a loaded (memory-dumped) image; the file layout gave no SSNs" in logs("info")
    plain = build_pe(exports, file_version=(10, 0, 65001, 4))
    assert plugin._analyze_dll(plain.data).build_id == "10.0.65001.4-x64"
    assert logs("info").count("ntdll.dll: read as a loaded (memory-dumped) image; the file layout gave no SSNs") == 1


def test_load_a_memory_dumped_dll_file(tmp_path):
    dumped = build_pe([Export("NtA", code=x64_stub_win10(5)), Export("ZwA", alias_of="NtA")], mapped=True,
                      file_version=(10, 0, 65001, 5))
    path = tmp_path / "ntdll_dump.dll"
    path.write_bytes(dumped.data)
    assert plugin.load_table_file(str(path)).startswith("ntdll.dll 10.0.65001.5: 1 SSNs as build 10.0.65001.5-x64")


def test_mapped_fallback_keeps_the_file_layout_error_or_result(monkeypatch):
    with pytest.raises(ParseError, match="not a PE file"):
        plugin._analyze_dll(b"not a pe file" * 10)
    no_syscalls = build_pe([Export("DllMain", code=b"\xc3")], dll_name="user32.dll")
    table = plugin._analyze_dll(no_syscalls.data)
    assert table.ssns == {} and table.dll_name == "user32.dll"

    calls = []
    original = plugin.analyze_syscall_dll

    def file_fails_mapped_empty(blob, mapped=False):
        calls.append(mapped)
        if not mapped:
            raise ParseError("file layout broken")
        return original(no_syscalls.data)

    monkeypatch.setattr(plugin, "analyze_syscall_dll", file_fails_mapped_empty)
    with pytest.raises(ParseError, match="file layout broken"):
        plugin._analyze_dll(b"MZ")
    assert calls == [False, True]
