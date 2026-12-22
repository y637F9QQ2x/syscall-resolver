"""Offline stand-in for the parts of the Binary Ninja Python API used by this plugin (tests only).

Signatures follow the real API (checked against Binary Ninja 6.0's Python
sources) so that wrong argument lists fail here just as they would in the
product.  Module-level lists record what the plugin did; ``_reset_all()``
clears every piece of shared state between tests.
"""

from __future__ import annotations

import enum
import json
from contextlib import contextmanager
from typing import Any, Callable, Dict, List, Optional, Sequence

# --------------------------------------------------------------------------- enums (values as in enums.py, MIT)


class SegmentFlag(enum.IntFlag):
    SegmentExecutable = 1
    SegmentWritable = 2
    SegmentReadable = 4
    SegmentContainsData = 8
    SegmentContainsCode = 16
    SegmentDenyWrite = 32
    SegmentDenyExecute = 64


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


# --------------------------------------------------------------------------- shared recorder state

LOG: List[tuple] = []  # (level, text, logger)
MESSAGES: List[tuple] = []  # (title, text, buttons, icon)
REPORTS: List[tuple] = []  # (view or None, title, contents, plaintext)
PROMPTS: List[tuple] = []  # (function name, args)
RESPONSES: Dict[str, List[Any]] = {}
STATE: Dict[str, Any] = {"ui": False}


def queue_response(function: str, value: Any) -> None:
    """Script the next answer of an interaction function (FIFO per function)."""
    RESPONSES.setdefault(function, []).append(value)


def _answer(function: str, args: tuple, default: Any = None) -> Any:
    PROMPTS.append((function, args))
    queue = RESPONSES.get(function)
    return queue.pop(0) if queue else default


def _reset_all() -> None:
    LOG.clear()
    MESSAGES.clear()
    REPORTS.clear()
    PROMPTS.clear()
    RESPONSES.clear()
    STATE["ui"] = False
    PluginCommand.reset()
    Settings.reset()


# --------------------------------------------------------------------------- logging


def _logger(level: str) -> Callable[..., None]:
    def write(text: Any, logger: str = "") -> None:
        LOG.append((level, str(text), logger))
    write.__name__ = f"log_{level}"
    return write


log_debug = _logger("debug")
log_info = _logger("info")
log_warn = _logger("warn")
log_error = _logger("error")
log_alert = _logger("alert")


class Logger:
    def __init__(self, session_id: int = 0, logger_name: str = "") -> None:
        self.session_id = session_id
        self.name = logger_name

    def log_debug(self, text: Any) -> None:
        LOG.append(("debug", str(text), self.name))

    def log_info(self, text: Any) -> None:
        LOG.append(("info", str(text), self.name))

    def log_warn(self, text: Any) -> None:
        LOG.append(("warn", str(text), self.name))

    def log_error(self, text: Any) -> None:
        LOG.append(("error", str(text), self.name))


# --------------------------------------------------------------------------- plugin commands


class PluginCommand:
    registered: List[Dict[str, Any]] = []

    @classmethod
    def reset(cls) -> None:
        cls.registered = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Callable, is_valid: Optional[Callable]) -> None:
        if not isinstance(name, str) or not isinstance(description, str) or not callable(action):
            raise TypeError("PluginCommand registration needs (str, str, callable[, callable])")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable")
        cls.registered.append({"kind": kind, "name": name, "description": description, "action": action,
                               "is_valid": is_valid})

    @classmethod
    def register(cls, name: str, description: str, action: Callable, is_valid: Optional[Callable] = None) -> None:
        cls._add("view", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Callable,
                             is_valid: Optional[Callable] = None) -> None:
        cls._add("address", name, description, action, is_valid)

    @classmethod
    def register_for_range(cls, name: str, description: str, action: Callable,
                           is_valid: Optional[Callable] = None) -> None:
        cls._add("range", name, description, action, is_valid)

    @classmethod
    def register_for_function(cls, name: str, description: str, action: Callable,
                              is_valid: Optional[Callable] = None) -> None:
        cls._add("function", name, description, action, is_valid)

    @classmethod
    def find(cls, name: str) -> Dict[str, Any]:
        matches = [c for c in cls.registered if c["name"] == name]
        if len(matches) != 1:
            raise KeyError(f"{len(matches)} commands named {name!r}")
        return matches[0]


# --------------------------------------------------------------------------- settings


class Settings:
    """Dict-backed settings; values are stored per (key, resource id)."""

    _groups: Dict[str, str] = {}
    _schema: Dict[str, Dict[str, Any]] = {}
    _values: Dict[tuple, Any] = {}

    def __init__(self, instance_id: Optional[str] = None, handle: Any = None) -> None:
        self.instance_id = instance_id or "default"

    @classmethod
    def reset(cls) -> None:
        cls._groups = {}
        cls._schema = {}
        cls._values = {}

    def register_group(self, group: str, title: str) -> bool:
        self._groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        props = json.loads(properties)
        group = key.split(".", 1)[0]
        if group not in self._groups or "." not in key:
            return False
        for required in ("title", "type", "description"):
            if required not in props:
                raise ValueError(f"setting {key} lacks {required!r}")
        if props["type"] not in ("array", "boolean", "number", "string", "object"):
            raise ValueError(f"setting {key} has an invalid type")
        self._schema[key] = props
        return True

    def contains(self, key: str) -> bool:
        return key in self._schema

    def keys(self) -> List[str]:
        return sorted(self._schema)

    @staticmethod
    def _resource_id(resource: Any) -> Any:
        return None if resource is None else id(resource)

    def _get(self, key: str, resource: Any, expected: str) -> Any:
        props = self._schema[key]  # KeyError for unregistered keys, like an invalid lookup
        if props["type"] != expected:
            raise TypeError(f"{key} is a {props['type']} setting, not {expected}")
        for scope in (self._resource_id(resource), None):
            if (key, scope) in self._values:
                return self._values[(key, scope)]
        return props.get("default")

    def _set(self, key: str, value: Any, resource: Any, expected: str) -> bool:
        if self._schema.get(key, {}).get("type") != expected:
            raise TypeError(f"{key} is not a {expected} setting")
        self._values[(key, self._resource_id(resource))] = value
        return True

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key, resource, "boolean"))

    def get_double(self, key: str, resource: Any = None) -> float:
        return float(self._get(key, resource, "number"))

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key, resource, "number"))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._get(key, resource, "string"))

    def get_string_list(self, key: str, resource: Any = None) -> List[str]:
        return list(self._get(key, resource, "array") or [])

    def set_bool(self, key: str, value: bool, resource: Any = None,
                 scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, bool(value), resource, "boolean")

    def set_double(self, key: str, value: float, resource: Any = None,
                   scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, float(value), resource, "number")

    def set_integer(self, key: str, value: int, resource: Any = None,
                    scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, int(value), resource, "number")

    def set_string(self, key: str, value: str, resource: Any = None,
                   scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, str(value), resource, "string")

    def set_string_list(self, key: str, value: Sequence[str], resource: Any = None,
                        scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, list(value), resource, "array")


# --------------------------------------------------------------------------- background tasks


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self.progress = initial_progress_text
        self.can_cancel = can_cancel
        self.cancelled = False
        self.finished = False
        self.progress_history: List[str] = [initial_progress_text]

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "progress" and "progress_history" in self.__dict__:
            self.__dict__["progress_history"].append(value)
        object.__setattr__(self, name, value)

    def finish(self) -> None:
        self.finished = True

    def cancel(self) -> None:
        self.cancelled = True


class BackgroundTaskThread(BackgroundTask):
    """``start()`` runs ``run()`` synchronously so tests can inspect the outcome right away."""

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        super().__init__(initial_progress_text, can_cancel)
        self.started = False

    def run(self) -> None:
        pass

    def start(self) -> None:
        if self.started:
            raise RuntimeError("Can not call run more than once per thread")
        self.started = True
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        return None


# --------------------------------------------------------------------------- interaction


def core_ui_enabled() -> bool:
    return bool(STATE["ui"])


def user_directory() -> Optional[str]:
    return None


def get_open_filename_input(prompt: str, ext: str = "") -> Optional[str]:
    return _answer("get_open_filename_input", (prompt, ext))


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    return _answer("get_save_filename_input", (prompt, ext, default_name))


def get_text_line_input(prompt: str, title: str) -> Optional[str]:
    return _answer("get_text_line_input", (prompt, title))


def get_choice_input(prompt: str, title: str, choices: List[str]) -> Optional[int]:
    return _answer("get_choice_input", (prompt, title, list(choices)))


def show_message_box(title: str, text: str, buttons: MessageBoxButtonSet = MessageBoxButtonSet.OKButtonSet,
                     icon: MessageBoxIcon = MessageBoxIcon.InformationIcon) -> MessageBoxButtonResult:
    """Records the message; the answer is scripted with ``queue_response("show_message_box", ...)`` (default OK)."""
    MESSAGES.append((title, text, buttons, icon))
    queue = RESPONSES.get("show_message_box")
    return queue.pop(0) if queue else MessageBoxButtonResult.OKButton


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append((None, title, contents, plaintext))


def show_plain_text_report(title: str, contents: str) -> None:
    REPORTS.append((None, title, contents, contents))


# --------------------------------------------------------------------------- core objects


class Architecture:
    def __init__(self, name: str) -> None:
        self.name = name

    def __repr__(self) -> str:
        return f"<arch: {self.name}>"


class Type:
    """Minimal type object: what ``Function.set_user_type`` receives."""

    def __init__(self, text: str) -> None:
        self.text = text

    def immutable_copy(self) -> "Type":
        return self

    def __str__(self) -> str:
        return self.text


class TypeLibrary:
    def __init__(self, name: str, objects: Optional[Dict[str, Type]] = None) -> None:
        self.name = name
        self.named_objects = dict(objects or {})

    def get_named_object(self, name: Any) -> Optional[Type]:
        return self.named_objects.get(str(name))


class Platform:
    def __init__(self, name: str, arch: Optional[Architecture] = None,
                 type_libraries: Sequence[TypeLibrary] = ()) -> None:
        self.name = name
        self.arch = arch
        self.type_libraries = list(type_libraries)

    def get_type_libraries_by_name(self, name: str) -> List[TypeLibrary]:
        return [lib for lib in self.type_libraries if lib.name == name]


class Symbol:
    def __init__(self, sym_type: SymbolType, addr: int, short_name: str, full_name: Optional[str] = None,
                 raw_name: Optional[str] = None, binding: Any = None, namespace: Any = None,
                 ordinal: int = 0) -> None:
        self.type = sym_type
        self.address = addr
        self.name = short_name
        self.short_name = short_name
        self.full_name = full_name or short_name
        self.raw_name = raw_name or short_name
        self.auto = False

    def __repr__(self) -> str:
        return f"<{self.type.name}: {self.name} @ {self.address:#x}{' (auto)' if self.auto else ''}>"


def _auto_symbol(addr: int, name: str) -> Symbol:
    sym = Symbol(SymbolType.FunctionSymbol, addr, name)
    sym.auto = True
    return sym


class AddressRange:
    def __init__(self, start: int, end: int) -> None:
        self.start = start
        self.end = end

    def __len__(self) -> int:
        return self.end - self.start


class Segment:
    def __init__(self, start: int, end: int,
                 flags: int = SegmentFlag.SegmentReadable | SegmentFlag.SegmentExecutable) -> None:
        self.start = start
        self.end = end
        self.flags = int(flags)

    @property
    def length(self) -> int:
        return self.end - self.start

    @property
    def executable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentExecutable)

    @property
    def readable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentReadable)

    @property
    def writable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentWritable)


class TagType:
    def __init__(self, name: str, icon: str) -> None:
        self.name = name
        self.icon = icon


class Tag:
    def __init__(self, tag_type: TagType, data: str) -> None:
        self.type = tag_type
        self.data = data


class FileMetadata:
    def __init__(self, filename: str = "") -> None:
        self.filename = filename
        self.session_id = 1


class Function:
    def __init__(self, view: "BinaryView", start: int, end: Optional[int] = None, *,
                 ranges: Optional[Sequence[tuple]] = None, name: Optional[str] = None, user_name: bool = False,
                 arch: Optional[Architecture] = None, instruction_starts: Optional[Sequence[int]] = None) -> None:
        self._view = view
        self._start = start
        spans = list(ranges) if ranges is not None else [(start, end if end is not None else start + 1)]
        self.address_ranges = [AddressRange(s, e) for s, e in spans]
        self._arch = arch
        self.comments: Dict[int, str] = {}
        self.address_tags: Dict[int, List[Tag]] = {}
        self.function_tags: List[Tag] = []
        self.has_user_type = False
        self.user_type: Optional[Type] = None
        self.instruction_starts = sorted(instruction_starts or [])
        label = name or f"sub_{start:x}"
        self._symbol = Symbol(SymbolType.FunctionSymbol, start, label) if user_name else _auto_symbol(start, label)

    @property
    def view(self) -> "BinaryView":
        return self._view

    @property
    def start(self) -> int:
        return self._start

    @property
    def arch(self) -> Optional[Architecture]:
        return self._arch or self._view.arch

    @property
    def symbol(self) -> Symbol:
        return self._view.user_symbols.get(self._start) or self._symbol

    @property
    def name(self) -> str:
        return self.symbol.name

    @name.setter
    def name(self, value: str) -> None:
        self._view.define_user_symbol(Symbol(SymbolType.FunctionSymbol, self._start, value))

    def contains(self, addr: int) -> bool:
        return any(r.start <= addr < r.end for r in self.address_ranges)

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        self._view.mutations.append(("function_comment", addr))
        self.comments[addr] = comment

    def get_tags_at(self, addr: int, arch: Optional[Architecture] = None, auto: Optional[bool] = None) -> List[Tag]:
        return list(self.address_tags.get(addr, []))

    @property
    def tags(self) -> List[tuple]:
        """``(arch, address, Tag)`` for every address tag (the real API returns an iterable TagList)."""
        return [(self.arch, addr, tag) for addr, tags in sorted(self.address_tags.items()) for tag in tags]

    def remove_user_address_tag(self, addr: int, tag: Tag, arch: Optional[Architecture] = None) -> None:
        tags = self.address_tags.get(addr, [])
        if tag in tags:
            tags.remove(tag)
            if not tags:
                del self.address_tags[addr]
            self._view.mutations.append(("remove_function_tag", addr))

    def add_tag(self, tag_type: str, data: str, addr: Optional[int] = None, auto: bool = False,
                arch: Optional[Architecture] = None) -> None:
        resolved = self._view.get_tag_type(tag_type)
        if resolved is None:
            return  # the real API silently ignores unknown tag types
        if addr is None:
            self.function_tags.append(Tag(resolved, data))
        else:
            self.address_tags.setdefault(addr, []).append(Tag(resolved, data))
        self._view.mutations.append(("function_tag", addr))

    def set_user_type(self, value: Any) -> None:
        if isinstance(value, str):
            value = Type(value)
        self.user_type = value.immutable_copy()
        self.has_user_type = True
        self._view.mutations.append(("type", self._start))

    def get_instruction_containing_address(self, addr: int, arch: Optional[Architecture] = None) -> Optional[int]:
        if not self.contains(addr):
            return None
        starts = [s for s in self.instruction_starts if s <= addr]
        return starts[-1] if starts else addr


class BinaryView:
    """Bytearray-backed view with the subset of BinaryView used by the plugin."""

    def __init__(self, data: bytes = b"", *, start: int = 0, arch: Optional[str] = "x86_64",
                 segments: Optional[Sequence[Segment]] = None, view_type: str = "PE", filename: str = "sample.exe",
                 parent_view: Optional["BinaryView"] = None, platform: Optional[Platform] = None,
                 type_libraries: Sequence[TypeLibrary] = ()) -> None:
        self._data = bytearray(data)
        self._start = start
        self.arch = Architecture(arch) if arch else None
        self.platform = platform
        self.view_type = view_type
        self.file = FileMetadata(filename)
        self.parent_view = parent_view
        self.segments = list(segments) if segments is not None else [Segment(start, start + len(data))]
        self.comments: Dict[int, str] = {}
        self.tags: Dict[int, List[Tag]] = {}
        self._tag_types: Dict[str, TagType] = {}
        self.functions: List[Function] = []
        self.user_symbols: Dict[int, Symbol] = {}
        self.other_symbols: List[Symbol] = []
        self.type_libraries = list(type_libraries)
        self.undo_groups = 0
        self.open_undo: Optional[str] = None
        self.mutations: List[tuple] = []
        self.reads: List[tuple] = []

    # -- geometry / bytes
    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + len(self._data)

    @property
    def length(self) -> int:
        return len(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def read(self, addr: int, length: int) -> bytes:
        self.reads.append((addr, length))
        lo = max(addr, self._start) - self._start
        hi = min(addr + length, self.end) - self._start
        return bytes(self._data[lo:hi]) if hi > lo else b""

    # -- comments
    @property
    def address_comments(self) -> Dict[int, str]:
        """Read-only copy of the non-empty view (data) comments, as the real property returns."""
        return {addr: text for addr, text in self.comments.items() if text}

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        self.mutations.append(("comment", addr))
        self.comments[addr] = comment

    # -- tags
    def get_tag_type(self, name: str) -> Optional[TagType]:
        return self._tag_types.get(name)

    def create_tag_type(self, name: str, icon: str) -> TagType:
        tag_type = TagType(name, icon)
        self._tag_types[name] = tag_type
        self.mutations.append(("tag_type", name))
        return tag_type

    def add_tag(self, addr: int, tag_type_name: str, data: str, user: bool = True) -> None:
        tag_type = self.get_tag_type(tag_type_name)
        if tag_type is None:
            return  # the real API silently ignores unknown tag types
        self.tags.setdefault(addr, []).append(Tag(tag_type, data))
        self.mutations.append(("tag", addr))

    def get_tags_at(self, addr: int, auto: Optional[bool] = None) -> List[Tag]:
        return list(self.tags.get(addr, []))

    def get_tags(self, auto: Optional[bool] = None) -> List[tuple]:
        """``(address, Tag)`` for every data tag (not the function address tags), as in the real API."""
        return [(addr, tag) for addr, tags in sorted(self.tags.items()) for tag in tags]

    def remove_user_data_tag(self, addr: int, tag: Tag) -> None:
        tags = self.tags.get(addr, [])
        if tag in tags:
            tags.remove(tag)
            if not tags:
                del self.tags[addr]
            self.mutations.append(("remove_tag", addr))

    def all_tags(self) -> Dict[int, List[Tag]]:
        """Test helper (not part of the real API): data tags plus every function's address tags."""
        merged: Dict[int, List[Tag]] = {addr: list(tags) for addr, tags in self.tags.items()}
        for func in self.functions:
            for addr, tags in func.address_tags.items():
                merged.setdefault(addr, []).extend(tags)
        return merged

    # -- functions / symbols
    def add_fake_function(self, start: int, end: Optional[int] = None, **kwargs: Any) -> Function:
        func = Function(self, start, end, **kwargs)
        self.functions.append(func)
        return func

    def get_function_at(self, addr: int, plat: Optional[Platform] = None) -> Optional[Function]:
        return next((f for f in self.functions if f.start == addr), None)

    def get_functions_containing(self, addr: int, plat: Optional[Platform] = None) -> List[Function]:
        return [f for f in self.functions if f.contains(addr)]

    def define_user_symbol(self, sym: Symbol) -> None:
        self.user_symbols[sym.address] = sym
        self.mutations.append(("symbol", sym.address))

    def get_symbols_by_name(self, name: str, namespace: Any = None,
                            ordered_filter: Optional[List[SymbolType]] = None) -> List[Symbol]:
        symbols = list(self.user_symbols.values()) + self.other_symbols + [f._symbol for f in self.functions]
        seen, result = set(), []
        for sym in symbols:
            if sym is not None and sym.name == name and (sym.address, sym.name) not in seen:
                seen.add((sym.address, sym.name))
                result.append(sym)
        return result

    # -- undo
    @contextmanager
    def undoable_transaction(self):
        self.undo_groups += 1
        self.open_undo = "transaction"
        try:
            yield
        finally:
            self.open_undo = None

    def begin_undo_actions(self, anonymous_allowed: bool = True) -> str:
        self.open_undo = f"undo-{self.undo_groups}"
        return self.open_undo

    def commit_undo_actions(self, id: Optional[str] = None) -> None:
        self.undo_groups += 1
        self.open_undo = None

    # -- type libraries
    def get_type_library(self, name: str) -> Optional[TypeLibrary]:
        return next((lib for lib in self.type_libraries if lib.name == name), None)

    def add_type_library(self, lib: TypeLibrary) -> None:
        if lib not in self.type_libraries:
            self.type_libraries.append(lib)
            self.mutations.append(("type_library", lib.name))

    def import_library_object(self, name: str, lib: Optional[TypeLibrary] = None) -> Optional[Type]:
        libraries = [lib] if lib is not None else self.type_libraries
        for library in libraries:
            found = library.get_named_object(name)
            if found is not None:
                return found
        return None

    # -- reports
    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        REPORTS.append((self, title, contents, plaintext))

    def show_plain_text_report(self, title: str, contents: str) -> None:
        REPORTS.append((self, title, contents, contents))


FakeBinaryView = BinaryView
