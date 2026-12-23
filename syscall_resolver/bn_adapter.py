"""Binary Ninja glue: read views into core inputs and write core results back as annotations."""

from __future__ import annotations

import functools
import os
import stat
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

import binaryninja as bn

from .core.errors import ParseError
from .core.report import COMMENT_PREFIX, format_comment, merge_comment, remove_resolver_lines
from .core.scanner import ResolvedSyscall
from .core.stubs import CONTEXT_SPAN, KIND_DYNAMIC, KIND_HELLS_GATE

__all__ = [
    "LOGGER_NAME",
    "TAG_TYPE_NAME",
    "ApplySummary",
    "RemoveSummary",
    "ScanRegion",
    "annotation_address",
    "apply_results",
    "ask_choice",
    "ask_open_path",
    "ask_save_path",
    "ask_yes_no",
    "code_instruction_starts",
    "dedupe_by_address",
    "function_arch",
    "function_ranges",
    "iter_regions",
    "log",
    "merge_ranges",
    "path_exists",
    "raw_file_bytes",
    "read_regular_file",
    "remove_annotations",
    "show_message",
    "show_report",
    "ui_enabled",
    "view_arch",
    "view_ranges",
    "write_file_atomic",
]

LOGGER_NAME = "Syscall Resolver"
TAG_TYPE_NAME = "Syscall"
TAG_ICON = "⚙"
#: Bytes scanned per region.  Small enough that cancellation is polled often and that the core's
#: per-call caps (candidates, stubs) cannot be reached inside one region.
CHUNK_SIZE = 1 << 20
CHUNK_OVERLAP = CONTEXT_SPAN  # every stub and its heuristic context fits in the overlap
MAX_RAW_FILE = 256 * 1024 * 1024
NTDLL_TYPE_LIBRARY = "ntdll.dll"
#: Results annotated between two progress updates / cancellation polls.
APPLY_BATCH = 1000

_BN_ARCH = {"x86_64": "x64", "x86": "x86"}


@dataclass(frozen=True)
class ScanRegion:
    """Bytes read from the view; ``start`` is the address of ``data[0]``.

    Findings that start in ``[own_start, own_end)`` belong to this region.  The owned intervals of
    the regions of one range partition it, and every owned address has at least half the chunk
    overlap of context on both sides (except at the ends of the range).  Both default to the whole
    region.
    """

    start: int
    data: bytes
    own_start: Optional[int] = None
    own_end: Optional[int] = None

    def __post_init__(self) -> None:
        if self.own_start is None:
            object.__setattr__(self, "own_start", self.start)
        if self.own_end is None:
            object.__setattr__(self, "own_end", self.start + len(self.data))

    def owns(self, address: int) -> bool:
        return self.own_start <= address < self.own_end


@dataclass
class ApplySummary:
    comments: int = 0
    tags: int = 0
    renamed: int = 0
    typed: int = 0
    kept_user_names: int = 0
    ambiguous: int = 0
    errors: int = 0
    cancelled: bool = False


@dataclass
class RemoveSummary:
    comments: int = 0
    tags: int = 0
    errors: int = 0
    cancelled: bool = False


# --------------------------------------------------------------------------- logging / UI


def log(level: str, message: str) -> None:
    writer = {"debug": bn.log_debug, "info": bn.log_info, "warn": bn.log_warn, "error": bn.log_error}[level]
    writer(message, LOGGER_NAME)


def ui_enabled() -> bool:
    check = getattr(bn, "core_ui_enabled", None)
    try:
        return bool(check()) if callable(check) else False
    except Exception:  # never let a UI probe break a command
        return False


def _text(value: object) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    text = str(value).strip()
    return text or None


def ask_open_path(prompt: str, ext: str = "") -> Optional[str]:
    return _text(bn.get_open_filename_input(prompt, ext))


def ask_save_path(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    return _text(bn.get_save_filename_input(prompt, ext, default_name))


def ask_choice(prompt: str, title: str, choices: Sequence[str]) -> Optional[int]:
    answer = bn.get_choice_input(prompt, title, list(choices))
    return answer if isinstance(answer, int) and 0 <= answer < len(choices) else None


def ask_yes_no(title: str, text: str) -> bool:
    """``True`` only when the user answers Yes (No, closing the box or no UI count as No)."""
    answer = bn.show_message_box(title, text, bn.MessageBoxButtonSet.YesNoButtonSet, bn.MessageBoxIcon.QuestionIcon)
    return answer == bn.MessageBoxButtonResult.YesButton


def path_exists(path: str) -> bool:
    """Whether anything (also a dangling link) already has the name ``path``."""
    return os.path.lexists(path)


def show_message(title: str, text: str, *, error: bool = False) -> None:
    icon = bn.MessageBoxIcon.ErrorIcon if error else bn.MessageBoxIcon.InformationIcon
    bn.show_message_box(title, text, bn.MessageBoxButtonSet.OKButtonSet, icon)


def show_report(bv, title: str, markdown: str, plaintext: str) -> None:
    shower = getattr(bv, "show_markdown_report", None) if bv is not None else None
    if callable(shower):
        shower(title, markdown, plaintext)
    else:
        bn.show_markdown_report(title, markdown, plaintext)


# --------------------------------------------------------------------------- BN objects -> core inputs


def view_arch(bv) -> Optional[str]:
    """``"x64"``/``"x86"`` for the view's default architecture, ``None`` otherwise."""
    return _BN_ARCH.get(getattr(getattr(bv, "arch", None), "name", None))


def function_arch(func) -> Optional[str]:
    return _BN_ARCH.get(getattr(getattr(func, "arch", None), "name", None))


def merge_ranges(ranges: Iterable[Tuple[int, int]]) -> List[Tuple[int, int]]:
    merged: List[Tuple[int, int]] = []
    for start, end in sorted((s, e) for s, e in ranges if e > s):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def view_ranges(bv, executable_only: bool = True) -> Tuple[List[Tuple[int, int]], str]:
    """Address ranges to scan and a note describing the choice.

    Readable executable segments are used; without any (or with
    ``executable_only=False``) all readable segments, and for views without
    segments (raw data) the whole view.
    """
    segments = list(getattr(bv, "segments", None) or [])
    if not segments:
        return merge_ranges([(bv.start, bv.end)]), "whole view (no segments)"
    readable = [s for s in segments if getattr(s, "readable", True)]
    if executable_only:
        executable = [(s.start, s.end) for s in readable if getattr(s, "executable", False)]
        if executable:
            return merge_ranges(executable), f"{len(executable)} executable segment(s)"
        return merge_ranges((s.start, s.end) for s in readable), "all readable segments (none is executable)"
    return merge_ranges((s.start, s.end) for s in readable), f"{len(readable)} readable segment(s)"


def function_ranges(func) -> List[Tuple[int, int]]:
    ranges = [(r.start, r.end) for r in (getattr(func, "address_ranges", None) or [])]
    return merge_ranges(ranges)


def iter_regions(bv, ranges: Iterable[Tuple[int, int]], *, chunk_size: int = CHUNK_SIZE,
                 overlap: int = CHUNK_OVERLAP) -> Iterator[ScanRegion]:
    """Read ``ranges`` in chunks; consecutive chunks of one range overlap by ``overlap`` bytes.

    The boundary between two chunks' owned intervals (:class:`ScanRegion`) lies in the middle of
    their overlap, so a finding is kept from the chunk that saw it with full context.  Callers keep
    each chunk's owned findings and merge them with :func:`dedupe_by_address` (see the plugin's scan task).
    """
    if chunk_size <= overlap:
        raise ValueError("chunk_size must be larger than overlap")
    for start, end in ranges:
        pos = start
        while pos < end:
            read_start = max(start, pos - overlap)
            read_end = min(end, pos + chunk_size)
            data = bv.read(read_start, read_end - read_start) or b""
            own_start = start if pos == start else pos - overlap // 2
            own_end = end if read_end >= end else read_end - overlap // 2
            yield ScanRegion(read_start, bytes(data), own_start, own_end)
            pos = read_end


def read_regular_file(path: str, limit: int) -> bytes:
    """The bytes of the regular file ``path``; at most ``limit`` bytes are read.

    Directories, devices, FIFOs and other special files are rejected before they are opened (a
    FIFO would block, ``/dev/zero`` never ends), and the opened file is checked again.  Every
    failure raises :class:`ParseError`.
    """
    name = os.path.basename(str(path)) or str(path)
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            raise ParseError(f"{name} is not a regular file")
        with open(path, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise ParseError(f"{name} is not a regular file")
            if info.st_size > limit:
                raise ParseError(f"{name} is larger than {limit:#x} bytes")
            blob = stream.read(limit + 1)
    except ParseError:
        raise  # our own size / not-a-regular-file errors keep their original message
    except (OSError, ValueError) as exc:  # ValueError: embedded NUL, or a path too long for Windows
        raise ParseError(f"cannot read {path}: {exc}") from None
    if len(blob) > limit:
        raise ParseError(f"{name} is larger than {limit:#x} bytes")
    return blob


#: Name parts of the temporary file :func:`write_file_atomic` creates next to its target.
TEMP_PREFIX = ".syscall-resolver-"
TEMP_SUFFIX = ".part"


def write_file_atomic(path: str, blob: bytes) -> None:
    """Write ``blob`` to ``path`` so that ``path`` holds either its old or its new contents.

    The bytes go to a temporary file with a random name, created exclusively next to ``path``
    (``tempfile.mkstemp``: an existing file or link of that name is never opened, followed or
    overwritten), flushed to disk and then renamed over ``path``.  Nothing is ever deleted: when
    writing or renaming fails, the error names the unfinished temporary file, which may remain.
    """
    target = os.fspath(path)
    directory = os.path.dirname(os.path.abspath(target))
    handle, temporary = tempfile.mkstemp(prefix=TEMP_PREFIX, suffix=TEMP_SUFFIX, dir=directory)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(blob)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
    except OSError as exc:
        raise OSError(f"{exc} (the unfinished temporary file {os.path.basename(temporary)} "
                      "may remain next to it)") from exc


def raw_file_bytes(bv, limit: int = MAX_RAW_FILE) -> bytes:
    """The bytes of the file behind ``bv`` (its parent ``Raw`` view when there is one)."""
    raw = getattr(bv, "parent_view", None) or bv
    length = raw.end - raw.start
    if length > limit:
        raise ValueError(f"the file is {length:#x} bytes; at most {limit:#x} are read")
    return bytes(raw.read(raw.start, length) or b"")


# --------------------------------------------------------------------------- core results -> BN


@contextmanager
def _undo_group(bv) -> Iterator[None]:
    transaction = getattr(bv, "undoable_transaction", None)
    if callable(transaction):
        with transaction():
            yield
        return
    begin = getattr(bv, "begin_undo_actions", None)
    state = begin() if callable(begin) else None
    try:
        yield
    finally:
        commit = getattr(bv, "commit_undo_actions", None)
        if callable(commit):
            commit(state)


def annotation_address(bv, address: int) -> int:
    """Start of the instruction containing ``address`` when a function covers it, else ``address``."""
    for func in bv.get_functions_containing(address) or []:
        getter = getattr(func, "get_instruction_containing_address", None)
        if callable(getter):
            start = getter(address)
            if start is not None:
                return start
    return address


def _set_comment(bv, address: int, line: str) -> None:
    functions = bv.get_functions_containing(address) or []
    if functions:
        for func in functions:
            func.set_comment_at(address, merge_comment(func.get_comment_at(address), line))
    else:
        bv.set_comment_at(address, merge_comment(bv.get_comment_at(address), line))


def _ensure_tag_type(bv) -> None:
    if bv.get_tag_type(TAG_TYPE_NAME) is None:
        bv.create_tag_type(TAG_TYPE_NAME, TAG_ICON)


def _refresh_tag(tags, line: str) -> Optional[bool]:
    """Update an existing resolver tag: ``False`` if already current, ``True`` if rewritten, ``None`` if absent."""
    for tag in tags or []:
        tag_type = getattr(getattr(tag, "type", None), "name", None)
        if tag_type == TAG_TYPE_NAME and str(getattr(tag, "data", "")).startswith(COMMENT_PREFIX):
            if tag.data == line:
                return False
            tag.data = line
            return True
    return None


def _set_tag(bv, address: int, line: str) -> bool:
    """Add or refresh this plugin's tag at ``address``; ``False`` when it is already up to date.

    Inside functions an address tag is used (visible in the graph view), elsewhere a data tag.
    """
    changed = False
    functions = bv.get_functions_containing(address) or []
    for func in functions:
        state = _refresh_tag(func.get_tags_at(address), line)
        if state is None:
            func.add_tag(TAG_TYPE_NAME, line, address)
            state = True
        changed = changed or state
    if not functions:
        getter = getattr(bv, "get_tags_at", None)
        state = _refresh_tag(getter(address) if callable(getter) else None, line)
        if state is None:
            bv.add_tag(address, TAG_TYPE_NAME, line, True)
            state = True
        changed = state
    return changed


def _unique_name(bv, name: str, address: int) -> str:
    getter = getattr(bv, "get_symbols_by_name", None)
    if callable(getter):
        if any(getattr(sym, "address", address) != address for sym in getter(name) or []):
            return f"{name}_{address:x}"
    return name


def _library_prototype(bv, name: str):
    importer = getattr(bv, "import_library_object", None)
    if not callable(importer):
        return None
    library = None
    get_library = getattr(bv, "get_type_library", None)
    if callable(get_library):
        library = get_library(NTDLL_TYPE_LIBRARY)
    if library is None:
        platform = getattr(bv, "platform", None)
        finder = getattr(platform, "get_type_libraries_by_name", None)
        found = finder(NTDLL_TYPE_LIBRARY) if callable(finder) else []
        if found:
            library = found[0]
            adder = getattr(bv, "add_type_library", None)
            if callable(adder):
                adder(library)
    spellings = [name] + (["Zw" + name[2:]] if name.startswith("Nt") else [])
    for spelling in spellings:
        result = importer(spelling, library) if library is not None else importer(spelling)
        if isinstance(result, tuple):  # documented return shape of some API versions
            result = result[-1] if result else None
        if result is not None:
            return result
    return None


def _has_default_name(func) -> bool:
    """True for analysis-generated ``sub_...`` names (not user, export, import or debug-info names)."""
    symbol = getattr(func, "symbol", None)
    if symbol is None:
        return True
    return bool(getattr(symbol, "auto", False)) and str(getattr(symbol, "name", "")).startswith("sub_")


def _name_function(bv, result: ResolvedSyscall, rename: bool, prototypes: bool, summary: ApplySummary) -> None:
    func = bv.get_function_at(result.address)
    if func is None:
        return
    if len(result.names) != 1:
        summary.ambiguous += 1
        return
    target = result.names[0]
    if not _has_default_name(func):
        if func.name != target and not func.name.startswith(target + "_"):
            summary.kept_user_names += 1
        return
    if rename:
        func.name = _unique_name(bv, target, func.start)
        summary.renamed += 1
    if prototypes and not getattr(func, "has_user_type", False):
        prototype = _library_prototype(bv, target)
        if prototype is not None:
            func.set_user_type(prototype)
            summary.typed += 1


def apply_results(bv, results: Sequence[ResolvedSyscall], *, comments: bool = True, tags: bool = True,
                  rename: bool = True, prototypes: bool = True,
                  should_cancel: Optional[Callable[[], bool]] = None,
                  progress: Optional[Callable[[int, int], None]] = None) -> ApplySummary:
    """Annotate ``bv`` in one undo group.

    Comments and tags carry :func:`~.core.report.format_comment`; earlier
    resolver lines are replaced, other comment text is kept.  A function that
    starts exactly at a stub with one unambiguous name is renamed only while
    it has an analysis-generated ``sub_...`` name, and then gets the
    ``ntdll.dll`` type-library prototype if it has no user type yet.  User,
    export, import and debug-info names are never changed.

    Every :data:`APPLY_BATCH` results ``progress(done, total)`` is called and
    ``should_cancel()`` is polled; when it returns true the batch stops with
    ``summary.cancelled`` set (the edits made so far stay in the one undo group).
    """
    summary = ApplySummary()
    if not results:
        return summary
    total = len(results)
    with _undo_group(bv):
        if tags:
            _ensure_tag_type(bv)
        for index, result in enumerate(results):
            if index and index % APPLY_BATCH == 0:
                if progress is not None:
                    progress(index, total)
                if should_cancel is not None and should_cancel():
                    summary.cancelled = True
                    break
            try:
                address = annotation_address(bv, result.address)
                line = format_comment(result)
                if comments:
                    _set_comment(bv, address, line)
                    summary.comments += 1
                if tags and _set_tag(bv, address, line):
                    summary.tags += 1
                if (rename or prototypes) and result.ssn_known and result.names:
                    _name_function(bv, result, rename, prototypes, summary)
            except Exception as exc:  # one bad address must not abort the batch
                summary.errors += 1
                log("warn", f"could not annotate {result.address:#x}: {exc}")
    return summary


def code_instruction_starts(bv, addresses: Iterable[int], *, should_cancel: Optional[Callable[[], bool]] = None,
                            progress: Optional[Callable[[int], None]] = None) -> List[int]:
    """The ``addresses`` at which a function of ``bv`` has an instruction start (in the given order).

    Raw byte matches inside other instructions, in data or outside any function are dropped.  Every
    :data:`APPLY_BATCH` addresses ``progress(done)`` is called and ``should_cancel()`` is polled; when it
    returns true the check stops and returns what it kept so far.
    """
    kept = []
    for index, address in enumerate(addresses):
        if index and index % APPLY_BATCH == 0:
            if progress is not None:
                progress(index)
            if should_cancel is not None and should_cancel():
                break
        for func in bv.get_functions_containing(address) or []:
            getter = getattr(func, "get_instruction_containing_address", None)
            if callable(getter) and getter(address) == address:
                kept.append(address)
                break
    return kept


def _is_resolver_tag(tag) -> bool:
    return (getattr(getattr(tag, "type", None), "name", None) == TAG_TYPE_NAME
            and str(getattr(tag, "data", "")).startswith(COMMENT_PREFIX))


def _has_resolver_line(text: Optional[str]) -> bool:
    return any(line.startswith(COMMENT_PREFIX) for line in str(text or "").split("\n"))


def _removal_work(bv) -> Iterator[Tuple[str, Callable[[], None]]]:
    """``(kind, action)`` for every resolver comment and tag of ``bv``; ``kind`` is "comment" or "tag"."""
    for func in list(getattr(bv, "functions", None) or []):
        for address, text in dict(getattr(func, "comments", None) or {}).items():
            if _has_resolver_line(text):
                yield "comment", functools.partial(func.set_comment_at, address, remove_resolver_lines(text))
        for arch, address, tag in list(getattr(func, "tags", None) or []):
            if _is_resolver_tag(tag):
                yield "tag", functools.partial(func.remove_user_address_tag, address, tag, arch)
    for address, text in dict(getattr(bv, "address_comments", None) or {}).items():
        if _has_resolver_line(text):
            yield "comment", functools.partial(bv.set_comment_at, address, remove_resolver_lines(text))
    for address, tag in list(bv.get_tags() or []):
        if _is_resolver_tag(tag):
            yield "tag", functools.partial(bv.remove_user_data_tag, address, tag)


def remove_annotations(bv, *, should_cancel: Optional[Callable[[], bool]] = None,
                       progress: Optional[Callable[[int], None]] = None) -> RemoveSummary:
    """Remove this plugin's comment lines and ``Syscall`` tags from ``bv`` in one undo group.

    Comment lines that start with :data:`~.core.report.COMMENT_PREFIX` are dropped and other comment
    text is kept; ``Syscall`` tags whose data starts with the prefix are removed.  Function names and
    prototypes are left alone: they cannot be told apart from the user's own.  Every
    :data:`APPLY_BATCH` edits ``progress(done)`` is called and ``should_cancel()`` is polled; when it
    returns true the removal stops with ``cancelled`` set (the edits made so far stay in the one undo group).
    """
    summary = RemoveSummary()
    with _undo_group(bv):
        for index, (kind, action) in enumerate(_removal_work(bv)):
            if index and index % APPLY_BATCH == 0:
                if progress is not None:
                    progress(index)
                if should_cancel is not None and should_cancel():
                    summary.cancelled = True
                    break
            try:
                action()
            except Exception as exc:  # one bad address must not abort the batch
                summary.errors += 1
                log("warn", f"could not remove a {kind}: {exc}")
                continue
            if kind == "comment":
                summary.comments += 1
            else:
                summary.tags += 1
    return summary


_KIND_RANK = {KIND_HELLS_GATE: 2, KIND_DYNAMIC: 1}  # as in core.stubs: known-SSN kinds win overlaps


def _preference(result: ResolvedSyscall) -> Tuple[int, float]:
    return -_KIND_RANK.get(result.kind, 0), result.confidence


def dedupe_by_address(results: Iterable[ResolvedSyscall]) -> List[ResolvedSyscall]:
    """Merge the findings of all chunks: one per address, none overlapping, sorted by address.

    The chunks of :func:`iter_regions` overlap, so bytes near a chunk edge are matched twice, once
    with truncated context (``mov eax, SSN`` cut off before ``mov r10, rcx`` reads as a ``dynamic``
    stub).  Findings at one address or with overlapping bytes are reduced to one as in the core: a
    known SSN beats ``dynamic``, which beats ``hells_gate``; then the more confident finding wins.
    """
    best: Dict[int, ResolvedSyscall] = {}
    for result in results:
        current = best.get(result.address)
        if current is None or _preference(result) > _preference(current):
            best[result.address] = result
    kept: List[ResolvedSyscall] = []
    for address in sorted(best):
        result = best[address]
        if kept and kept[-1].address + len(kept[-1].instruction_bytes) > address:
            if _preference(result) > _preference(kept[-1]):
                kept[-1] = result
            continue
        kept.append(result)
    return kept
