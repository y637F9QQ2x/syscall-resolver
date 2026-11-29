"""End-to-end tests of the plugin commands against the fake Binary Ninja API."""

import functools

import binaryninja as bn
import pytest

from syscall_resolver import plugin
from syscall_resolver.core.errors import ParseError
from syscall_resolver.core.ssn_table import SsnDatabase, load_default_database
from synth import Export, build_pe, ntdll_x64, x64_stub_win10

BASE = 0x140001000
PROTOTYPE = bn.Type("NTSTATUS NtAllocateVirtualMemory(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG)")
RESOLVER = bytes.fromhex("81 38 4c 8b d1 b8 75 10 0f b6 50 05 0f b6 40 04 c1 e2 08 0b c2 c3")


def sample_code():
    code = bytearray(b"\xcc" * 0x180)
    code[0x000:0x020] = x64_stub_win10(0x18)  # NtAllocateVirtualMemory
    code[0x040:0x04B] = bytes.fromhex("4c 8b d1 b8 50 00 00 00 41 ff e3")  # indirect: NtProtectVirtualMemory
    code[0x080:0x08C] = bytes.fromhex("4c 8b d1 8b 05 f2 0f 00 00 0f 05 c3")  # Hell's Gate HellDescent
    code[0x0C0:0x0C0 + len(RESOLVER)] = RESOLVER
    code[0x100:0x120] = x64_stub_win10(0x777)  # no table defines this SSN
    code[0x140:0x160] = x64_stub_win10(0x115B)  # name differs between the bundled builds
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
    setting("build", "26100.9549", bv)
    options = plugin.Options.from_settings(bv)
    assert (options.build, options.min_confidence, options.tags, options.database_paths) == (
        "26100.9549", 0.8, False, ("a.json.gz",))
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


def test_scan_binary_end_to_end():
    bv = sample_view()
    task = plugin.scan_view(bv)
    assert task.completed and task.finished and task.can_cancel
    found = {r.address - BASE: r for r in task.results}
    assert sorted(found) == [0x000, 0x040, 0x080, 0x0C0, 0x100, 0x140]
    assert (found[0].kind, found[0].names, found[0].confidence) == ("direct", ["NtAllocateVirtualMemory"], 0.95)
    assert (found[0x40].kind, found[0x40].names) == ("indirect", ["NtProtectVirtualMemory"])
    assert (found[0x80].kind, found[0xC0].kind) == ("dynamic", "hells_gate")
    assert found[0x100].names == [] and found[0x100].confidence == pytest.approx(0.475)
    assert found[0x140].names == ["NtDxgkGetContextQos", "NtDxgkGetNativeFenceLogDetail"]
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
    assert "Build filter: none (8 builds known)" in markdown and plaintext.startswith(title)
    assert any(text.startswith("Syscall Resolver: evil.exe: 6 findings") for text in logs("info"))
    assert bv.undo_groups == 1


def test_scan_respects_settings():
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


def test_build_filter_and_unknown_build():
    setting("build", "26100.9549")
    task = plugin.scan_view(sample_view())
    ambiguous = next(r for r in task.results if r.address == BASE + 0x140)
    assert ambiguous.names == ["NtDxgkGetNativeFenceLogDetail"] and ambiguous.confidence == 0.95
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


def test_chunk_edges_do_not_duplicate_findings(monkeypatch):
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
    code[at + 1:at + 3] = (0x115B).to_bytes(2, "little")
    setting("minConfidence", 0.5)
    assert plugin.scan_view(bn.BinaryView(bytes(code), start=BASE)).results == []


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
    description = plugin.load_table_command(None)
    assert description.startswith("ntdll.dll 10.0.65000.1: 3 SSNs as build 10.0.65000.1-x64 (x64 numbering")
    other = SsnDatabase()
    other.add_table("lab-build-x64", {5: "NtLabOnly"}, source="lab")
    db_file = tmp_path / "lab.json.gz"
    other.save(db_file)
    bn.queue_response("get_open_filename_input", str(db_file))
    assert plugin.load_table_command(None) == "lab.json.gz: 1 builds, 1 SSNs"
    assert plugin.session_database().builds() == ["10.0.65000.1-x64", "lab-build-x64"]
    assert plugin.load_table_command(None) is None  # dialog cancelled


def test_load_table_errors(tmp_path, monkeypatch):
    junk = tmp_path / "junk.bin"
    junk.write_bytes(b"\x00" * 64)
    bn.queue_response("get_open_filename_input", str(junk))
    assert plugin.load_table_command(None) is None
    assert any(text.startswith(f"cannot load {junk}") for text in logs("error")) and bn.MESSAGES == []
    bn.STATE["ui"] = True
    bn.queue_response("get_open_filename_input", str(tmp_path / "missing.dll"))
    assert plugin.load_table_command(None) is None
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
    path = plugin.export_database_command(None)
    assert path == str(tmp_path / "export") + ".json.gz"
    exported = SsnDatabase.load(path)
    assert "lab-build-x64" in exported and set(load_default_database()) <= set(exported)
    bn.queue_response("get_save_filename_input", str(tmp_path / "plain.json"))
    assert plugin.export_database_command(None).endswith("plain.json")
    assert plugin.export_database_command(None) is None
    bv = sample_view()
    text = plugin.show_database_command(bv)
    assert text.startswith("# SSN database") and "| lab-build-x64 | x64 | 1 | - |" in text
    assert bn.REPORTS[-1][:2] == (bv, "Syscall Resolver: SSN database")


def test_database_paths_setting(tmp_path):
    extra = SsnDatabase()
    extra.add_table("extra-build-x64", {0x777: "NtFromExtraFile"})
    extra.save(tmp_path / "extra.json")
    setting("databasePaths", [str(tmp_path / "extra.json"), str(tmp_path / "missing.json.gz")])
    task = plugin.scan_view(sample_view())
    assert next(r for r in task.results if r.address == BASE + 0x100).names == ["NtFromExtraFile"]
    assert any(text.startswith("skipping SSN database") and "missing.json.gz" in text for text in logs("warn"))


def test_builds_that_cannot_be_merged_are_skipped(tmp_path):
    # Regression: one build id reused with another numbering made every scan and database command fail.
    extra = SsnDatabase()
    extra.add_table("10.0.26100.9818-x64", {0x777: "NtMislabelled"}, arch="wow64")
    extra.add_table("extra-build-x64", {0x777: "NtFromExtraFile"})
    extra.save(tmp_path / "extra.json")
    setting("databasePaths", [str(tmp_path / "extra.json")])
    plugin._add_session_table("10.0.26100.9549-x64", {0x778: "NtSessionOnly"}, arch="x86", source="")
    task = plugin.scan_view(sample_view())
    assert task.completed and len(task.results) == 6
    assert next(r for r in task.results if r.address == BASE + 0x100).names == ["NtFromExtraFile"]
    warnings = logs("warn")
    assert any(text.startswith("skipping build 10.0.26100.9818-x64 from ") and "extra.json" in text
               and "already registered with arch 'x64'" in text for text in warnings)
    assert any(text.startswith("skipping build 10.0.26100.9549-x64 from this session") for text in warnings)
    database = plugin.current_database(plugin.Options.from_settings())
    assert database.info("10.0.26100.9818-x64").arch == "x64" and "extra-build-x64" in database
    assert plugin.show_database_command(None).startswith("# SSN database")


def test_export_dialog_gets_a_file_filter(tmp_path):
    bn.queue_response("get_save_filename_input", str(tmp_path / "db"))
    assert plugin.export_database_command(None) == str(tmp_path / "db") + ".json.gz"
    [(_function, (_prompt, ext, default_name))] = [p for p in bn.PROMPTS if p[0] == "get_save_filename_input"]
    # Binary Ninja passes this to a Qt file dialog: a bare "json.gz" would only match a file of that name.
    assert ext == plugin.EXPORT_FILTER == "SSN database (*.json.gz *.json)"
    assert default_name == "ssn-database.json.gz"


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
