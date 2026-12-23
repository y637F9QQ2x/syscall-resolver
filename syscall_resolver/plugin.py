"""Plugin registration (commands, settings) and the command implementations."""

from __future__ import annotations

import functools
import json
import threading
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, List, Optional, Sequence, Tuple, Union

import binaryninja as bn

from . import bn_adapter as adapter
from .core.errors import ParseError
from .core.pe_exports import MAX_VERSION_CANDIDATES
from .core.report import database_markdown, results_markdown, results_plaintext
from .core.scanner import TABLE_ARCH_FOR_KIND, UNRESOLVED_FACTOR, ResolvedSyscall, scan_syscalls, select_builds
from .core.ssn_table import MAX_DB_BYTES, SsnDatabase
from .core.stubs import find_transfer_sites
from .core.syscall_dll import SyscallDllTable, analyze_syscall_dll

__all__ = [
    "MENU",
    "SETTINGS_GROUP",
    "BuildTableTask",
    "ExportDatabaseTask",
    "LoadTableTask",
    "RemoveAnnotationsTask",
    "RemoveTableTask",
    "ScanTask",
    "ShowDatabaseTask",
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
#: A scan stops collecting findings at this many (memory and annotation time stay bounded).
MAX_FINDINGS = 250_000
#: Problem ranges listed in a report's "Not fully scanned" line.
_REPORTED_PROBLEMS = 5
#: Raw syscall/sysenter/int 2Eh byte matches examined per scanned region (see find_transfer_sites).
MAX_TRANSFER_SITES_PER_REGION = 10_000
#: Unexplained transfer sites kept per scan over all regions (each one costs Binary Ninja calls to check).
MAX_TRANSFER_SITES_TOTAL = 10_000
#: Addresses listed in a report's line about syscall instructions that no finding explains.
_REPORTED_SITES = 10
#: Report line of a scan that had no SSN table to name its findings with (none is bundled).
NO_TABLES_NOTE = ("No SSN table is loaded, so no SSN is named: add the ntdll.dll / win32u.dll of the targeted "
                  "Windows version with 'Load SSN Table From File...' or 'Build SSN Table From This View', "
                  "or list database files in the 'Extra SSN databases' setting")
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
                        "the pattern score multiplied by the share of the selected builds that define this SSN "
                        "and agree on the first name, so "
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
                        "'Export SSN Database...') merged with the tables of this session before each scan."),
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


def _merge_session(db: SsnDatabase) -> None:
    """Add every build of ``db`` to the session, or none of them.

    The builds are merged into a copy that replaces the session only when all of them were
    accepted; a ``ValueError`` (a build id already used with another numbering, the build cap)
    leaves the session untouched.
    """
    global _SESSION_DB
    with _SESSION_LOCK:
        staged = _SESSION_DB.copy()
        for build_id in db:
            info = db.info(build_id)
            staged.add_table(build_id, db[build_id], arch=info.arch, source=info.source, on_conflict="override")
        _SESSION_DB = staged


def _remove_session_table(build_id: str) -> None:
    """Drop ``build_id`` from the session (:class:`KeyError` when it is not a session build)."""
    global _SESSION_DB
    with _SESSION_LOCK:
        _SESSION_DB = _SESSION_DB.without(build_id)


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
    """``databasePaths`` files + session tables (later sources win conflicts).

    No SSN table is bundled with the plugin: every table comes from a DLL or database file the
    user provides.
    """
    db = SsnDatabase()
    for path in (options.database_paths if options else ()):
        try:
            extra = SsnDatabase.from_bytes(adapter.read_regular_file(path, MAX_DB_BYTES))
        except (OSError, ParseError) as exc:
            adapter.log("warn", f"skipping SSN database {path}: {exc}")
            continue
        _merge_into(db, extra, path)
    _merge_into(db, session_database(), "this session")
    return db


def _table_warnings(table: SyscallDllTable) -> List[str]:
    """What :func:`analyze_syscall_dll` had to leave out of ``table`` (empty when nothing was lost)."""
    warnings = []
    if table.rejected_names:
        warnings.append(f"{len(table.rejected_names)} export names skipped (not valid system-call names, "
                        f"e.g. {table.rejected_names[0][:64]!r})")
    if table.version_scan_capped:
        warnings.append(f"version resource scan capped after {MAX_VERSION_CANDIDATES} signature hits; "
                        "the build id is not derived from a file version")
    return warnings


def add_dll_table(table: SyscallDllTable) -> None:
    for warning in _table_warnings(table):
        adapter.log("warn", f"{table.dll_name or 'DLL'}: {warning}")
    if not table.ssns:
        raise ValueError("no system-call stubs or Zw* exports were found")
    _add_session_table(table.build_id, table.ssns, arch=table.arch, source=(table.dll_name or "").lower())


def _describe_table(table: SyscallDllTable) -> str:
    version = table.file_version or ("(version scan capped)" if table.version_scan_capped else "(no version resource)")
    text = (f"{table.dll_name or 'DLL'} {version}: {len(table.ssns)} SSNs "
            f"as build {table.build_id} ({table.arch} numbering, method {table.method})")
    if table.mismatches:
        text += f"; {len(table.mismatches)} stub/sorted-Zw mismatches"
    if table.conflicts:
        text += f"; {len(table.conflicts)} duplicate-SSN conflicts"
    for warning in _table_warnings(table):
        text += f"; {warning}"
    return text


def _analyze_dll(blob: bytes) -> SyscallDllTable:
    """:func:`analyze_syscall_dll` on the file layout, and on the loaded-image (section-aligned) layout
    when the file layout raises :class:`ParseError` or yields no SSN, as for a DLL dumped from memory.

    The file layout's result (or error) stands unless the image layout yields SSNs; the log says which
    layout was used.
    """
    try:
        table: Optional[SyscallDllTable] = analyze_syscall_dll(blob)
        error: Optional[ParseError] = None
    except ParseError as exc:
        table, error = None, exc
    if table is not None and table.ssns:
        return table
    try:
        mapped = analyze_syscall_dll(blob, mapped=True)
    except ParseError:
        mapped = None
    if mapped is not None and mapped.ssns:
        adapter.log("info", f"{mapped.dll_name or 'DLL'}: read as a loaded (memory-dumped) image; the file "
                            "layout gave no SSNs")
        return mapped
    if error is not None:
        raise error
    return table


def _parse_table_file(blob: bytes) -> Union[SyscallDllTable, SsnDatabase]:
    """A syscall DLL (``MZ``) is analysed, anything else is parsed as an SSN database."""
    if blob[:2] == b"MZ":
        return _analyze_dll(blob)
    return SsnDatabase.from_bytes(blob)


def _add_table_file(name: str, parsed: Union[SyscallDllTable, SsnDatabase]) -> str:
    if isinstance(parsed, SyscallDllTable):
        add_dll_table(parsed)
        return _describe_table(parsed)
    _merge_session(parsed)
    return f"{name}: {len(parsed)} builds, {parsed.entry_count} SSNs"


def load_table_file(path: str) -> str:
    """Add a syscall DLL (ntdll/win32u) or an SSN database file to the session; returns a description."""
    parsed = _parse_table_file(adapter.read_regular_file(path, MAX_INPUT_FILE))
    return _add_table_file(Path(path).name, parsed)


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
        #: Addresses of syscall/sysenter/int 2Eh instructions (at instruction starts) that no finding explains.
        self.unattributed_sites: List[int] = []
        self.completed = False

    def run(self) -> None:
        try:
            self._run()
        except Exception:
            adapter.log("error", f"scan failed:\n{traceback.format_exc()}")

    def _scan_region(self, region: adapter.ScanRegion, db: SsnDatabase,
                     build: str) -> Tuple[List[ResolvedSyscall], Optional[str]]:
        """Findings of one region and, when it was not fully scanned, a note saying why.

        A hard cap of the core (ParseError) first costs only the resolver heuristic, whose candidates
        are the cheapest to plant: the exact stub patterns are still reported.  Only when that is not
        enough is the region skipped.
        """
        where = f"{len(region.data):#x} bytes at {region.start:#x}"
        try:
            # minConfidence is applied after merging the chunks, so that a match with truncated
            # context at a chunk edge cannot outlive the better match it duplicates.
            return scan_syscalls(region.data, self.arch, db, build or None, base=region.start), None
        except ParseError as exc:
            if self.arch == "x64":
                try:
                    found = scan_syscalls(region.data, self.arch, db, build or None, base=region.start,
                                          find_resolvers=False)
                except ParseError:
                    pass
                else:
                    return found, f"resolver heuristic skipped for {where}: {exc}"
            return [], f"skipped {where}: {exc}"

    def _stop_if_cancelled(self) -> bool:
        if self.cancelled:
            adapter.log("warn", "scan cancelled; nothing was annotated")
        return self.cancelled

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
        incomplete: List[str] = []
        raw_sites: List[int] = []
        capped_regions = 0  # regions whose search for unexplained transfer sites stopped early
        truncated = False
        for region in adapter.iter_regions(self.bv, self.ranges):
            if self._stop_if_cancelled():
                return
            self.progress = f"{MENU}: scanning {region.start:#x} ({min(done / total, 1.0):.0%})"
            found, problem = self._scan_region(region, db, build)
            if problem is not None:
                adapter.log("warn", problem)
                incomplete.append(problem)
            # Each finding is kept from the region that owns its address, i.e. that saw it with full context.
            findings += [r for r in found if region.owns(r.address)]
            sites, capped = find_transfer_sites(region.data, self.arch, stubs=found,
                                                limit=MAX_TRANSFER_SITES_PER_REGION)
            owned = [region.start + offset for offset in sites if region.owns(region.start + offset)]
            room = max(0, MAX_TRANSFER_SITES_TOTAL - len(raw_sites))
            if len(owned) > room:
                owned, capped = owned[:room], True
            capped_regions += capped
            raw_sites += owned
            done += len(region.data)
            if self._stop_if_cancelled():  # before the next region is read
                return
            if len(findings) >= MAX_FINDINGS:
                note = f"truncated: stopped after {len(findings)} findings at {region.start:#x}"
                adapter.log("warn", note)
                incomplete.append(note)
                truncated = True
                break
        merged = adapter.dedupe_by_address(findings)
        self.results = [r for r in merged if r.confidence >= options.min_confidence]
        hidden = len(merged) - len(self.results)
        self.progress = f"{MENU}: checking {len(raw_sites)} {_transfer_names(self.arch)} sites"

        def site_progress(index: int) -> None:
            self.progress = f"{MENU}: checking {_transfer_names(self.arch)} sites {index}/{len(raw_sites)}"

        self.unattributed_sites = adapter.code_instruction_starts(self.bv, raw_sites,
                                                                  should_cancel=lambda: self.cancelled,
                                                                  progress=site_progress)
        if self._stop_if_cancelled():
            return
        self.progress = f"{MENU}: annotating {len(self.results)} findings"
        annotated = [0]

        def annotation_progress(index: int, count: int) -> None:
            annotated[0] = index
            self.progress = f"{MENU}: annotating {index}/{count}"

        self.summary = adapter.apply_results(self.bv, self.results, comments=options.comments, tags=options.tags,
                                             rename=options.rename, prototypes=options.prototypes,
                                             should_cancel=lambda: self.cancelled, progress=annotation_progress)
        s = self.summary
        if s.cancelled:
            adapter.log("warn", f"annotation cancelled after {annotated[0]} of {len(self.results)} findings; "
                                "one undo step reverts them")
            return
        count = f"at least {len(self.results)}" if truncated else str(len(self.results))
        adapter.log("info", f"{self.title}: {count} findings; {s.comments} comments, {s.tags} tags, "
                            f"{s.renamed} renamed, {s.typed} typed, {s.kept_user_names} existing names kept, "
                            f"{s.ambiguous} ambiguous, {s.errors} errors; "
                            f"{len(incomplete)} range(s) not fully scanned")
        notes = []
        if hidden:
            notes.append(f"Hidden below the minimum confidence {options.min_confidence:.2f}: {hidden} finding(s)")
        missing = _missing_numberings(merged, db, build)
        notes += missing
        sites_note = _sites_note(self.unattributed_sites, capped_regions, self.arch)
        if sites_note:
            notes.append(sites_note)
        for note in notes:
            adapter.log("info", note)
        if capped_regions:
            adapter.log("warn", f"the search for {_transfer_names(self.arch)} instructions stopped after "
                                f"{MAX_TRANSFER_SITES_PER_REGION} byte matches that no finding explains in a region "
                                f"(or {MAX_TRANSFER_SITES_TOTAL} in the whole scan) in {capped_regions} region(s); "
                                "the count is a lower bound")
        if not len(db):
            adapter.log("info", NO_TABLES_NOTE)
        if options.show_report:
            context = [
                f"Architecture: {self.arch}",
                f"Scanned: {self.note or 'selected ranges'}",
                f"Build filter: {build or 'none'} ({len(db)} builds known)",
                f"Minimum confidence: {options.min_confidence:.2f}",
            ]
            if incomplete:
                more = " ..." if len(incomplete) > _REPORTED_PROBLEMS else ""
                context.append(f"Not fully scanned: {len(incomplete)} range(s): "
                               + "; ".join(incomplete[:_REPORTED_PROBLEMS]) + more)
            if not len(db):
                context.append(NO_TABLES_NOTE)
            context += notes
            adapter.show_report(self.bv, self.title,
                                results_markdown(self.results, title=self.title, context=context, truncated=truncated),
                                results_plaintext(self.results, title=self.title, context=context,
                                                  truncated=truncated))
        self.completed = True


def _transfer_names(arch: str) -> str:
    return "syscall / int 2Eh" if arch == "x64" else "sysenter / int 2Eh"


def _sites_note(sites: Sequence[int], capped_regions: int, arch: str) -> Optional[str]:
    """Report line about instructions that enter the kernel but belong to no finding (``None`` when none).

    ``capped_regions`` counts the regions whose search stopped early.
    """
    if not sites and not capped_regions:
        return None
    head = (f"{_transfer_names(arch)} instructions that no finding explains (gadgets, helpers or unrecognised "
            "stub shapes): ")
    if not sites:
        return (head + f"0 found at instruction starts; the search stopped early in {capped_regions} region(s), "
                "so more may exist")
    count = f"at least {len(sites)}" if capped_regions else str(len(sites))
    listed = ", ".join(f"{address:#x}" for address in sites[:_REPORTED_SITES])
    more = f" (first {_REPORTED_SITES} listed)" if len(sites) > _REPORTED_SITES else ""
    return head + f"{count} at {listed}{more}"


def _missing_numberings(results: Sequence[ResolvedSyscall], db: SsnDatabase, build: str) -> List[str]:
    """Report lines for known-SSN findings whose numbering no selected table has.

    Their names are empty and their confidence includes the no-name factor although the SSN was not
    checked against any table.  Nothing is said for an empty database (``NO_TABLES_NOTE`` covers it).
    """
    if not len(db):
        return []
    try:
        selected = select_builds(db, build)
    except ValueError:
        selected = None
    arches = {db.info(b).arch for b in (db.builds() if selected is None else selected)}
    counts: dict = {}
    for result in results:
        wanted = TABLE_ARCH_FOR_KIND.get(result.kind)
        if result.ssn_known and wanted and not arches.intersection(wanted):
            counts[wanted] = counts.get(wanted, 0) + 1
    return [f"No selected SSN table has the {' or '.join(wanted)} numbering, so {count} finding(s) that need it "
            f"have no name and carry the {UNRESOLVED_FACTOR} no-name factor in their confidence"
            for wanted, count in sorted(counts.items())]


class BuildTableTask(bn.BackgroundTaskThread):
    """Build an SSN table from the file behind a view (ntdll.dll / win32u.dll) and add it to the session."""

    def __init__(self, bv) -> None:
        super().__init__(f"{MENU}: building SSN table", True)
        self.bv = bv
        self.table: Optional[SyscallDllTable] = None

    def _stop_if_cancelled(self) -> bool:
        if self.cancelled:
            adapter.log("warn", "building the SSN table was cancelled; the session is unchanged")
        return self.cancelled

    def run(self) -> None:
        try:
            self.progress = f"{MENU}: reading file"
            blob = adapter.raw_file_bytes(self.bv)
            if self._stop_if_cancelled():
                return
            self.progress = f"{MENU}: parsing exports"
            table = _analyze_dll(blob)
            if self._stop_if_cancelled():
                return
            add_dll_table(table)
            self.table = table
            adapter.log("info", f"added {_describe_table(table)}")
        except (ParseError, ValueError) as exc:
            adapter.log("error", f"cannot build an SSN table from this view: {exc}")
        except Exception:
            adapter.log("error", f"building the SSN table failed:\n{traceback.format_exc()}")


class _CommandTask(bn.BackgroundTaskThread):
    """The work of a menu command, run off the UI thread and cancellable between its phases.

    Expected failures (unreadable or malformed files) are logged and, with a UI, shown in a
    message box as ``Cannot <action>``; anything else is logged with its traceback.
    """

    def __init__(self, progress: str) -> None:
        super().__init__(f"{MENU}: {progress}", True)

    def _action(self) -> str:
        raise NotImplementedError

    def _work(self) -> None:
        raise NotImplementedError

    def _stop_if_cancelled(self) -> bool:
        if self.cancelled:
            adapter.log("warn", f"{self._action()}: cancelled; nothing was changed")
        return self.cancelled

    def _fail(self, log_text: str, message: str) -> None:
        adapter.log("error", log_text)
        if adapter.ui_enabled():
            adapter.show_message(MENU, message, error=True)

    def run(self) -> None:
        try:
            self._work()
        except (OSError, ParseError, ValueError) as exc:
            self._fail(f"cannot {self._action()}: {exc}", f"Cannot {self._action()}:\n{exc}")
        except Exception as exc:
            self._fail(f"{self._action()} failed:\n{traceback.format_exc()}", str(exc))


class LoadTableTask(_CommandTask):
    """Add an ntdll.dll / win32u.dll file or an SSN database file to the session (``description`` on success)."""

    def __init__(self, path: str) -> None:
        super().__init__("loading an SSN table")
        self.path = path
        self.description: Optional[str] = None

    def _action(self) -> str:
        return f"load {self.path}"

    def _work(self) -> None:
        name = Path(self.path).name
        self.progress = f"{MENU}: reading {name}"
        blob = adapter.read_regular_file(self.path, MAX_INPUT_FILE)
        if self._stop_if_cancelled():
            return
        self.progress = f"{MENU}: parsing {name}"
        parsed = _parse_table_file(blob)
        if self._stop_if_cancelled():
            return
        self.progress = f"{MENU}: merging {name}"
        self.description = _add_table_file(name, parsed)
        adapter.log("info", f"added {self.description}")


class ExportDatabaseTask(_CommandTask):
    """Write the merged database to ``target`` (gzip when it ends in ``.gz``); ``path`` is set once written."""

    def __init__(self, bv, path: str) -> None:
        super().__init__("exporting the SSN database")
        self.bv = bv
        self.target = path
        self.path: Optional[str] = None

    def _action(self) -> str:
        return f"export the SSN database to {self.target}"

    def _work(self) -> None:
        self.progress = f"{MENU}: merging SSN databases"
        db = current_database(Options.from_settings(self.bv))
        if self._stop_if_cancelled():
            return
        self.progress = f"{MENU}: writing {Path(self.target).name}"
        blob = db.to_gzip_bytes() if self.target.lower().endswith(".gz") else db.to_json_bytes()
        if self._stop_if_cancelled():
            return
        adapter.write_file_atomic(self.target, blob)
        self.path = self.target
        adapter.log("info", f"wrote {len(db)} builds / {db.entry_count} SSNs to {self.target}")


class ShowDatabaseTask(_CommandTask):
    """Report the builds and ambiguous SSNs of the merged database (``text`` holds the Markdown)."""

    def __init__(self, bv) -> None:
        super().__init__("summarizing the SSN database")
        self.bv = bv
        self.text: Optional[str] = None

    def _action(self) -> str:
        return "show the SSN database"

    def _work(self) -> None:
        self.progress = f"{MENU}: merging SSN databases"
        text = database_markdown(current_database(Options.from_settings(self.bv)))
        if self._stop_if_cancelled():
            return
        self.text = text
        adapter.show_report(self.bv, f"{MENU}: SSN database", text, text)


class RemoveTableTask(_CommandTask):
    """Drop one build that 'Build SSN Table From This View' or 'Load SSN Table From File...' added."""

    def __init__(self, build_id: str) -> None:
        super().__init__("removing an SSN table")
        self.build_id = build_id
        self.removed = False

    def _action(self) -> str:
        return f"remove build {self.build_id} from this session"

    def _work(self) -> None:
        try:
            _remove_session_table(self.build_id)
        except KeyError:
            raise ValueError(f"build {self.build_id} is not a table of this session") from None
        self.removed = True
        adapter.log("info", f"removed build {self.build_id} from this session; "
                            f"{len(session_database())} session build(s) remain")


class RemoveAnnotationsTask(_CommandTask):
    """Remove this plugin's comment lines and 'Syscall' tags from a view (one undo step)."""

    def __init__(self, bv) -> None:
        super().__init__("removing annotations")
        self.bv = bv
        self.summary: Optional[adapter.RemoveSummary] = None

    def _action(self) -> str:
        return "remove the Syscall Resolver annotations"

    def _work(self) -> None:
        def progress(done: int) -> None:
            self.progress = f"{MENU}: removing annotations ({done} done)"

        summary = adapter.remove_annotations(self.bv, should_cancel=lambda: self.cancelled, progress=progress)
        self.summary = summary
        done = f"{summary.comments} comment(s) and {summary.tags} tag(s)"
        if summary.cancelled:
            adapter.log("warn", f"removing annotations cancelled after {done}; one undo step restores them")
            return
        adapter.log("info", f"removed {done} of {MENU}; {summary.errors} errors; function names and "
                            "prototypes were left unchanged")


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


def load_table_command(bv) -> Optional[LoadTableTask]:
    """Command: add an ntdll.dll / win32u.dll file or an SSN database file to this session.

    Only the file dialog runs on the UI thread; reading and parsing run in a background task.
    """
    path = adapter.ask_open_path("Select ntdll.dll, win32u.dll or an SSN database (.json / .json.gz)")
    if path is None:
        return None
    task = LoadTableTask(path)
    task.start()
    return task


def export_database_command(bv) -> Optional[ExportDatabaseTask]:
    """Command: write the merged database (extra database files + session tables) to a file."""
    chosen = adapter.ask_save_path("Export SSN database", EXPORT_FILTER, "ssn-database.json.gz")
    if chosen is None:
        return None
    path = chosen
    if not path.lower().endswith((".json", ".gz")):
        path += ".json.gz"
    # The save dialog only confirmed overwriting the name it returned, not the one with .json.gz appended.
    if path != chosen and adapter.path_exists(path) and not adapter.ask_yes_no(
            MENU, f"{path} already exists. Replace it?"):
        adapter.log("info", f"export cancelled: {path} already exists and was kept")
        return None
    task = ExportDatabaseTask(bv, path)
    task.start()
    return task


def show_database_command(bv) -> ShowDatabaseTask:
    """Command: show the builds and ambiguous SSNs of the merged database."""
    task = ShowDatabaseTask(bv)
    task.start()
    return task


def remove_table_command(bv) -> Optional[RemoveTableTask]:
    """Command: drop one build added in this session (database files listed in the settings stay)."""
    builds = session_database().builds()
    if not builds:
        adapter.log("info", "no SSN table was added in this session; nothing to remove")
        if adapter.ui_enabled():
            adapter.show_message(MENU, "No SSN table was added in this session.")
        return None
    choice = adapter.ask_choice("SSN table to remove from this session", MENU, builds)
    if choice is None:
        return None
    task = RemoveTableTask(builds[choice])
    task.start()
    return task


def remove_annotations_command(bv) -> RemoveAnnotationsTask:
    """Command: remove this plugin's comment lines and 'Syscall' tags from the view."""
    task = RemoveAnnotationsTask(bv)
    task.start()
    return task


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
     "Save the SSN tables of the configured database files and of this session as one database",
     export_database_command, _has_view),
    ("register", "Show SSN Database",
     "Show the known builds and the SSNs whose names differ between builds",
     show_database_command, _has_view),
    ("register", "Remove SSN Table From Session...",
     "Drop one build that was added to this session",
     remove_table_command, _has_view),
    ("register", "Remove Syscall Resolver Annotations",
     "Remove this plugin's comment lines and Syscall tags (names and prototypes are kept)",
     remove_annotations_command, _has_view),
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
