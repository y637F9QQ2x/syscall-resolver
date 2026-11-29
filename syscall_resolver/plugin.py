"""Plugin registration (commands, settings) and the command implementations."""

from __future__ import annotations

import functools
import json
import threading
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, List, Optional, Sequence, Tuple

import binaryninja as bn

from . import bn_adapter as adapter
from .core.errors import ParseError
from .core.report import database_markdown, results_markdown, results_plaintext
from .core.scanner import ResolvedSyscall, scan_syscalls, select_builds
from .core.ssn_table import SsnDatabase, load_default_database
from .core.syscall_dll import SyscallDllTable, analyze_syscall_dll

__all__ = [
    "MENU",
    "SETTINGS_GROUP",
    "BuildTableTask",
    "ScanTask",
    "Options",
    "add_dll_table",
    "current_database",
    "load_table_file",
    "register",
    "session_database",
]

MENU = "Syscall Resolver"
SETTINGS_GROUP = "syscall_resolver"
MAX_INPUT_FILE = 256 * 1024 * 1024
#: File-dialog filter in the Qt syntax that Binary Ninja's ``get_save_filename_input`` expects.
EXPORT_FILTER = "SSN database (*.json.gz *.json)"
_ARCH_CHOICES = ("x64", "x86")

_REGISTERED = False
_SESSION_DB = SsnDatabase()
_SESSION_LOCK = threading.RLock()

_NOT_PROJECT_OR_RESOURCE = ["SettingsProjectScope", "SettingsResourceScope"]
SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("build", {
        "title": "Windows build",
        "type": "string",
        "default": "",
        "description": ("Resolve SSNs only against matching builds: an exact build id (10.0.26100.9818-x64), "
                        "a version (10.0.26100.9818), a build number (26100) or build.revision (26100.9818). "
                        "Empty uses every known build."),
    }),
    ("minConfidence", {
        "title": "Minimum confidence",
        "type": "number",
        "default": 0.0,
        "minValue": 0,
        "maxValue": 1,
        "precision": 2,
        "description": ("Findings with a lower confidence (0-1) are neither annotated nor reported. Confidence is "
                        "the pattern score multiplied by the share of known builds that agree on the name, so "
                        "an SSN whose name differs between builds scores lower; 0 keeps every finding."),
    }),
    ("executableOnly", {
        "title": "Scan executable segments only",
        "type": "boolean",
        "default": True,
        "description": "Scan only executable segments (all readable segments when the view has none).",
    }),
    ("addComments", {
        "title": "Add comments",
        "type": "boolean",
        "default": True,
        "description": "Write a one-line comment at every finding; earlier resolver comments are replaced.",
    }),
    ("addTags", {
        "title": "Add tags",
        "type": "boolean",
        "default": True,
        "description": "Add a 'Syscall' tag at every finding.",
    }),
    ("renameFunctions", {
        "title": "Rename stub functions",
        "type": "boolean",
        "default": True,
        "description": ("Rename functions that start at a stub with one unambiguous name, "
                        "but only while they still have an analysis-generated sub_ name."),
    }),
    ("applyPrototypes", {
        "title": "Apply Nt* prototypes",
        "type": "boolean",
        "default": True,
        "description": ("Give such functions the prototype from the ntdll.dll type library "
                        "unless they already have a user type."),
    }),
    ("showReport", {
        "title": "Show report",
        "type": "boolean",
        "default": True,
        "description": "Show a Markdown report after each scan.",
        "ignore": _NOT_PROJECT_OR_RESOURCE,
    }),
    ("databasePaths", {
        "title": "Extra SSN databases",
        "type": "array",
        "elementType": "string",
        "default": [],
        "description": ("Paths of .json or .json.gz SSN databases (for example written by "
                        "'Export SSN Database...') merged with the bundled database before each scan."),
        "ignore": _NOT_PROJECT_OR_RESOURCE,
    }),
)
_DEFAULTS = {name: props["default"] for name, props in SETTINGS}


def _key(name: str) -> str:
    return f"{SETTINGS_GROUP}.{name}"


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, MENU)
    for name, props in SETTINGS:
        if settings.register_setting(_key(name), json.dumps(props)) is False and not settings.contains(_key(name)):
            adapter.log("warn", f"setting {_key(name)} could not be registered; its default is used")


@dataclass(frozen=True)
class Options:
    build: str
    min_confidence: float
    executable_only: bool
    comments: bool
    tags: bool
    rename: bool
    prototypes: bool
    show_report: bool
    database_paths: Tuple[str, ...]

    @classmethod
    def from_settings(cls, bv=None) -> "Options":
        settings = bn.Settings()

        def read(name: str, getter: str):
            # An unregistered key would make Binary Ninja return a type default (False, 0, ""), not ours.
            try:
                if not settings.contains(_key(name)):
                    return _DEFAULTS[name]
                return getattr(settings, getter)(_key(name), bv)
            except Exception:  # API difference: fall back to the default
                return _DEFAULTS[name]

        confidence = read("minConfidence", "get_double")
        try:
            confidence = min(1.0, max(0.0, float(confidence)))
        except (TypeError, ValueError):
            confidence = float(_DEFAULTS["minConfidence"])
        return cls(
            build=str(read("build", "get_string") or "").strip(),
            min_confidence=confidence,
            executable_only=bool(read("executableOnly", "get_bool")),
            comments=bool(read("addComments", "get_bool")),
            tags=bool(read("addTags", "get_bool")),
            rename=bool(read("renameFunctions", "get_bool")),
            prototypes=bool(read("applyPrototypes", "get_bool")),
            show_report=bool(read("showReport", "get_bool")),
            database_paths=tuple(str(p) for p in (read("databasePaths", "get_string_list") or []) if str(p).strip()),
        )


# --------------------------------------------------------------------------- databases


def session_database() -> SsnDatabase:
    """A snapshot of the tables added in this session ('Build SSN Table From This View' / 'Load ...')."""
    with _SESSION_LOCK:
        return _SESSION_DB.copy()


def _add_session_table(build_id: str, table, *, arch: str, source: str) -> None:
    # Background tasks and commands may run concurrently in Binary Ninja: serialize session updates.
    with _SESSION_LOCK:
        _SESSION_DB.add_table(build_id, table, arch=arch, source=source, on_conflict="override")


def _merge_into(db: SsnDatabase, other: SsnDatabase, origin: str) -> None:
    """Add every build of ``other`` to ``db`` (``other`` wins SSN conflicts).

    A build that cannot be merged (its id is already used with another numbering, or the build
    cap is reached) is skipped with a warning instead of failing every scan.
    """
    for build_id in other:
        info = other.info(build_id)
        try:
            db.add_table(build_id, other[build_id], arch=info.arch, source=info.source, on_conflict="override")
        except ValueError as exc:
            adapter.log("warn", f"skipping build {build_id} from {origin}: {exc}")


def current_database(options: Optional[Options] = None) -> SsnDatabase:
    """Bundled database + ``databasePaths`` files + session tables (later sources win conflicts)."""
    db = load_default_database()  # an independent copy
    for path in (options.database_paths if options else ()):
        try:
            extra = SsnDatabase.load(path)
        except (OSError, ParseError) as exc:
            adapter.log("warn", f"skipping SSN database {path}: {exc}")
            continue
        _merge_into(db, extra, path)
    _merge_into(db, session_database(), "this session")
    return db


def add_dll_table(table: SyscallDllTable) -> None:
    if not table.ssns:
        raise ValueError("no system-call stubs or Zw* exports were found")
    _add_session_table(table.build_id, table.ssns, arch=table.arch, source=(table.dll_name or "").lower())


def _describe_table(table: SyscallDllTable) -> str:
    text = (f"{table.dll_name or 'DLL'} {table.file_version or '(no version resource)'}: {len(table.ssns)} SSNs "
            f"as build {table.build_id} ({table.arch} numbering, method {table.method})")
    if table.mismatches:
        text += f"; {len(table.mismatches)} stub/sorted-Zw mismatches"
    if table.conflicts:
        text += f"; {len(table.conflicts)} duplicate-SSN conflicts"
    return text


def load_table_file(path: str) -> str:
    """Add a syscall DLL (ntdll/win32u) or an SSN database file to the session; returns a description."""
    source = Path(path)
    if source.stat().st_size > MAX_INPUT_FILE:
        raise ValueError(f"{source.name} is larger than {MAX_INPUT_FILE:#x} bytes")
    blob = source.read_bytes()
    if blob[:2] == b"MZ":
        table = analyze_syscall_dll(blob)
        add_dll_table(table)
        return _describe_table(table)
    db = SsnDatabase.from_bytes(blob)
    for build_id in db:
        info = db.info(build_id)
        _add_session_table(build_id, db[build_id], arch=info.arch, source=info.source)
    return f"{source.name}: {len(db)} builds, {db.entry_count} SSNs"


# --------------------------------------------------------------------------- background tasks


class ScanTask(bn.BackgroundTaskThread):
    """Scan address ranges of a view, annotate the findings and optionally show a report."""

    def __init__(self, bv, ranges: Sequence[Tuple[int, int]], arch: str, title: str, note: str = "",
                 options: Optional[Options] = None) -> None:
        super().__init__(f"{MENU}: scanning", True)
        self.bv = bv
        self.ranges = list(ranges)
        self.arch = arch
        self.title = title
        self.note = note
        self.options = options or Options.from_settings(bv)
        self.results: List[ResolvedSyscall] = []
        self.summary: Optional[adapter.ApplySummary] = None
        self.completed = False

    def run(self) -> None:
        try:
            self._run()
        except Exception:
            adapter.log("error", f"scan failed:\n{traceback.format_exc()}")

    def _run(self) -> None:
        options = self.options
        db = current_database(options)
        build = options.build
        try:
            select_builds(db, build)
        except ValueError as exc:
            adapter.log("warn", f"{exc}; resolving against all builds instead")
            build = ""
        total = sum(end - start for start, end in self.ranges) or 1
        done = 0
        findings: List[ResolvedSyscall] = []
        for region in adapter.iter_regions(self.bv, self.ranges):
            if self.cancelled:
                adapter.log("warn", "scan cancelled; nothing was annotated")
                return
            self.progress = f"{MENU}: scanning {region.start:#x} ({min(done / total, 1.0):.0%})"
            try:
                # minConfidence is applied after merging the chunks, so that a match with truncated
                # context at a chunk edge cannot outlive the better match it duplicates.
                findings += scan_syscalls(region.data, self.arch, db, build or None, base=region.start)
            except ParseError as exc:
                adapter.log("warn", f"skipped {len(region.data):#x} bytes at {region.start:#x}: {exc}")
            done += len(region.data)
        self.results = [r for r in adapter.dedupe_by_address(findings) if r.confidence >= options.min_confidence]
        self.progress = f"{MENU}: annotating {len(self.results)} findings"
        self.summary = adapter.apply_results(self.bv, self.results, comments=options.comments, tags=options.tags,
                                             rename=options.rename, prototypes=options.prototypes)
        s = self.summary
        adapter.log("info", f"{self.title}: {len(self.results)} findings; {s.comments} comments, {s.tags} tags, "
                            f"{s.renamed} renamed, {s.typed} typed, {s.kept_user_names} existing names kept, "
                            f"{s.ambiguous} ambiguous, {s.errors} errors")
        if options.show_report:
            context = [
                f"Architecture: {self.arch}",
                f"Scanned: {self.note or 'selected ranges'}",
                f"Build filter: {build or 'none'} ({len(db)} builds known)",
                f"Minimum confidence: {options.min_confidence:.2f}",
            ]
            adapter.show_report(self.bv, self.title,
                                results_markdown(self.results, title=self.title, context=context),
                                results_plaintext(self.results, title=self.title, context=context))
        self.completed = True


class BuildTableTask(bn.BackgroundTaskThread):
    """Build an SSN table from the file behind a view (ntdll.dll / win32u.dll) and add it to the session."""

    def __init__(self, bv) -> None:
        super().__init__(f"{MENU}: building SSN table", False)
        self.bv = bv
        self.table: Optional[SyscallDllTable] = None

    def run(self) -> None:
        try:
            table = analyze_syscall_dll(adapter.raw_file_bytes(self.bv))
            add_dll_table(table)
            self.table = table
            adapter.log("info", f"added {_describe_table(table)}")
        except (ParseError, ValueError) as exc:
            adapter.log("error", f"cannot build an SSN table from this view: {exc}")
        except Exception:
            adapter.log("error", f"building the SSN table failed:\n{traceback.format_exc()}")


# --------------------------------------------------------------------------- commands


def _safe(action: Callable) -> Callable:
    @functools.wraps(action)
    def wrapper(*args):
        try:
            return action(*args)
        except Exception as exc:
            adapter.log("error", f"{action.__name__} failed: {exc}\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, str(exc), error=True)
            return None
    return wrapper


def _safe_check(check: Callable) -> Callable:
    @functools.wraps(check)
    def wrapper(*args) -> bool:
        try:
            return bool(check(*args))
        except Exception:
            return False
    return wrapper


def _scan_arch(bv) -> Optional[str]:
    arch = adapter.view_arch(bv)
    if arch is not None:
        return arch
    choice = adapter.ask_choice("Architecture of the code to scan", MENU, _ARCH_CHOICES)
    return None if choice is None else _ARCH_CHOICES[choice]


def scan_view(bv) -> Optional[ScanTask]:
    """Command: scan the whole view (see the ``executableOnly`` setting)."""
    arch = _scan_arch(bv)
    if arch is None:
        adapter.log("warn", "scan skipped: no x64/x86 architecture selected")
        return None
    options = Options.from_settings(bv)
    ranges, note = adapter.view_ranges(bv, options.executable_only)
    task = ScanTask(bv, ranges, arch, f"{MENU}: {Path(str(getattr(bv.file, 'filename', '') or 'view')).name}",
                    note, options)
    task.start()
    return task


def scan_function(bv, func) -> Optional[ScanTask]:
    """Command: scan the bytes of one function."""
    arch = adapter.function_arch(func) or adapter.view_arch(bv)
    if arch is None:
        adapter.log("warn", "scan skipped: the function is not x64/x86 code")
        return None
    ranges = adapter.function_ranges(func)
    task = ScanTask(bv, ranges, arch, f"{MENU}: {func.name}", f"function {func.name} at {func.start:#x}",
                    Options.from_settings(bv))
    task.start()
    return task


def build_table_from_view(bv) -> BuildTableTask:
    """Command: add the SSN table of the open ntdll.dll / win32u.dll to this session."""
    task = BuildTableTask(bv)
    task.start()
    return task


def load_table_command(bv) -> Optional[str]:
    """Command: add an ntdll.dll / win32u.dll file or an SSN database file to this session."""
    path = adapter.ask_open_path("Select ntdll.dll, win32u.dll or an SSN database (.json / .json.gz)")
    if path is None:
        return None
    try:
        description = load_table_file(path)
    except (OSError, ParseError, ValueError) as exc:
        adapter.log("error", f"cannot load {path}: {exc}")
        if adapter.ui_enabled():
            adapter.show_message(MENU, f"Cannot load {path}:\n{exc}", error=True)
        return None
    adapter.log("info", f"added {description}")
    return description


def export_database_command(bv) -> Optional[str]:
    """Command: write the merged database (bundled + extra files + session) to a file."""
    path = adapter.ask_save_path("Export SSN database", EXPORT_FILTER, "ssn-database.json.gz")
    if path is None:
        return None
    if not (path.endswith(".json") or path.endswith(".gz")):
        path += ".json.gz"
    db = current_database(Options.from_settings(bv))
    db.save(path)
    adapter.log("info", f"wrote {len(db)} builds / {db.entry_count} SSNs to {path}")
    return path


def show_database_command(bv) -> str:
    """Command: show the builds and ambiguous SSNs of the merged database."""
    text = database_markdown(current_database(Options.from_settings(bv)))
    adapter.show_report(bv, f"{MENU}: SSN database", text, text)
    return text


def _has_view(bv) -> bool:
    return bv is not None


def _can_scan_view(bv) -> bool:
    return bv is not None and (getattr(bv, "arch", None) is None or adapter.view_arch(bv) is not None)


def _can_scan_function(bv, func) -> bool:
    return bv is not None and func is not None and (adapter.function_arch(func) or adapter.view_arch(bv)) is not None


COMMANDS = (
    ("register", "Scan Binary",
     "Find direct/indirect/hooked syscall stubs and SSN resolvers and name them by Windows build",
     scan_view, _can_scan_view),
    ("register_for_function", "Scan Current Function",
     "Find syscall stubs in the current function and name them by Windows build",
     scan_function, _can_scan_function),
    ("register", "Build SSN Table From This View",
     "Add the SSN table of the open ntdll.dll or win32u.dll to this session",
     build_table_from_view, _has_view),
    ("register", "Load SSN Table From File...",
     "Add an ntdll.dll / win32u.dll file or an SSN database file to this session",
     load_table_command, _has_view),
    ("register", "Export SSN Database...",
     "Save the bundled, configured and session SSN tables as one .json.gz database",
     export_database_command, _has_view),
    ("register", "Show SSN Database",
     "Show the known builds and the SSNs whose names differ between builds",
     show_database_command, _has_view),
)


def register() -> None:
    """Register settings and commands once; later calls do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return
    _REGISTERED = True
    _register_settings()
    for method, name, description, action, check in COMMANDS:
        getattr(bn.PluginCommand, method)(f"{MENU}\\{name}", description, _safe(action), _safe_check(check))
