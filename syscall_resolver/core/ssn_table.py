"""SSN (system service number) tables: building, merging, lookup and storage.

An :class:`SsnDatabase` is a read-only mapping ``{build_id: {ssn: name}}``
plus per-build metadata: the numbering ``arch`` and a free-text ``source``.
Numberings are ``"x64"`` (64-bit Windows), ``"wow64"`` (32-bit code on 64-bit
Windows: the x64 numbers plus WoW64-only services such as
``NtWow64ReadVirtualMemory64``) and ``"x86"`` (native 32-bit Windows).
It is serialized as JSON (optionally gzip-compressed)::

    {"format": "syscall-resolver.ssn-db", "version": 1,
     "builds": {"10.0.26100.9818-x64": {"arch": "x64", "source": "ntdll.dll",
                                        "ssns": {"0": "NtAccessCheck", ...}}}}
"""

from __future__ import annotations

import gzip
import json
import re
import zlib
from collections.abc import Mapping as MappingABC
from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, Iterable, Iterator, List, Mapping, Optional, Tuple, Union

from .errors import ParseError
from .pe_exports import PEExport

__all__ = [
    "FORMAT_NAME",
    "FORMAT_VERSION",
    "BuildInfo",
    "Resolution",
    "SsnDatabase",
    "build_ssn_table",
    "canonical_name",
    "is_valid_name",
    "load_default_database",
    "merge_tables",
]

FORMAT_NAME = "syscall-resolver.ssn-db"
FORMAT_VERSION = 1
MAX_SSN = 0xFFFF
MAX_BUILDS = 4096
MAX_DB_BYTES = 32 * 1024 * 1024
TABLE_ARCHES = ("x64", "wow64", "x86")
CONFLICT_POLICIES = ("error", "override", "keep")

_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,255}\Z")
_BUILD_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+\-]{0,95}\Z")
_SSN_KEY_RE = re.compile(r"(?:0|[1-9][0-9]{0,4})\Z")
_SOURCE_MAX = 512
#: Marker ending a merged source list that had to be shortened to :data:`_SOURCE_MAX` characters.
_SOURCE_MORE_RE = re.compile(r"\.\.\.\(at least ([0-9]{1,9}) more\)\Z")
#: Most '{' / '[' bytes a database that :meth:`SsnDatabase.from_dict` accepts can hold: the root and
#: 'builds' objects, two objects per build, and raw braces only inside the <= 512-character sources.
MAX_JSON_CONTAINERS = 2 * MAX_BUILDS + 2 + MAX_BUILDS * _SOURCE_MAX
#: gzip members accepted in one compressed database (gzip(1) writes one).
MAX_GZIP_MEMBERS = 64
_GZIP_MAGIC = b"\x1f\x8b"


def _gunzip_capped(blob: bytes, limit: int) -> bytes:
    """Inflate a gzip stream of at most :data:`MAX_GZIP_MEMBERS` members into at most ``limit`` bytes."""
    parts: List[bytes] = []
    total = 0
    members = 0
    data = blob
    while data:
        if data[:2] != _GZIP_MAGIC:
            if members and not data.strip(b"\x00"):
                break  # zero padding after the last member, which gzip(1) also accepts
            raise ParseError("invalid gzip data: " + ("trailing data after the last member" if members
                                                        else "not a gzip stream"))
        members += 1
        if members > MAX_GZIP_MEMBERS:
            raise ParseError(f"invalid gzip data: more than {MAX_GZIP_MEMBERS} gzip members")
        inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            chunk = inflater.decompress(data, limit - total + 1)  # max_length >= 1: 0 would mean "unlimited"
        except zlib.error as exc:
            raise ParseError(f"invalid gzip data: {exc}") from None
        total += len(chunk)
        if total > limit or inflater.unconsumed_tail:
            raise ParseError(f"decompressed SSN database exceeds {limit:#x} bytes")
        if not inflater.eof:
            raise ParseError("invalid gzip data: truncated stream")
        parts.append(chunk)
        data = inflater.unused_data
    return b"".join(parts)


def is_valid_name(name: object) -> bool:
    """Whether :meth:`SsnDatabase.add_table` accepts ``name`` as a system-call name."""
    return isinstance(name, str) and _NAME_RE.match(name) is not None


def _merge_sources(*parts: str) -> str:
    """Deduplicated ``+``-joined sources of at most :data:`_SOURCE_MAX` characters.

    When the list does not fit, whole entries are dropped from its end and a marker
    ``...(at least N more)`` is appended (an earlier marker's count is carried over).
    """
    names: List[str] = []
    omitted = 0
    for token in "+".join(parts).split("+"):
        more = _SOURCE_MORE_RE.match(token)
        if more:
            omitted += int(more.group(1))
        elif token and token not in names:
            names.append(token)
    joined = "+".join(names)
    if not omitted and len(joined) <= _SOURCE_MAX:
        return joined
    kept = list(names)
    while True:
        text = "+".join(kept + [f"...(at least {omitted + len(names) - len(kept)} more)"])
        if len(text) <= _SOURCE_MAX or not kept:
            return text[:_SOURCE_MAX]
        kept.pop()


def canonical_name(name: str) -> str:
    """``ZwFoo`` -> ``NtFoo``; other names are returned unchanged."""
    return "Nt" + name[2:] if name.startswith("Zw") and len(name) > 2 else name


def build_ssn_table(exports: Iterable[PEExport]) -> Dict[int, str]:
    """Derive ``{ssn: "Nt..."}`` from ``Zw*`` exports sorted by RVA.

    ntdll lays out its system-call stubs in SSN order, so the n-th distinct
    ``Zw*`` address is SSN n.  Forwarded exports are ignored and several
    ``Zw*`` names at one address count once (the alphabetically first wins).
    """
    zw = sorted(((e.rva, e.name) for e in exports
                 if e.name.startswith("Zw") and len(e.name) > 2 and e.forwarder is None))
    table: Dict[int, str] = {}
    last_rva: Optional[int] = None
    for rva, name in zw:
        if rva == last_rva:
            continue
        if len(table) > MAX_SSN:
            raise ParseError(f"more than {MAX_SSN + 1} distinct Zw* exports")
        table[len(table)] = canonical_name(name)
        last_rva = rva
    return table


def _build_sort_key(build_id: str) -> List[Tuple[int, Union[int, str]]]:
    return [(0, int(tok)) if tok.isdigit() else (1, tok) for tok in re.findall(r"[0-9]+|[^0-9]+", build_id)]


@dataclass(frozen=True)
class BuildInfo:
    arch: str
    source: str = ""


@dataclass(frozen=True)
class Resolution:
    """Candidate names for one SSN, best first.

    ``support[name]`` lists the builds that map the SSN to ``name``;
    ``considered`` is the number of (filtered) builds that define the SSN.
    """

    names: Tuple[str, ...]
    support: Mapping[str, Tuple[str, ...]]
    considered: int

    @property
    def agreement(self) -> float:
        """Fraction of the considered builds that agree with ``names[0]`` (0.0 when unresolved)."""
        if not self.names or not self.considered:
            return 0.0
        return len(self.support[self.names[0]]) / self.considered


class SsnDatabase(MappingABC):
    """Read-only mapping ``{build_id: {ssn: name}}``; extend it with :meth:`add_table`."""

    def __init__(self, tables: Optional[Mapping[str, Mapping[int, str]]] = None, *, arch: str = "x64",
                 source: str = "") -> None:
        self._tables: Dict[str, Dict[int, str]] = {}
        self._info: Dict[str, BuildInfo] = {}
        for build_id, table in (tables or {}).items():
            self.add_table(build_id, table, arch=arch, source=source)

    # -- mapping protocol ---------------------------------------------------
    def __getitem__(self, build_id: str) -> Mapping[int, str]:
        return MappingProxyType(self._tables[build_id])

    def __iter__(self) -> Iterator[str]:
        return iter(sorted(self._tables, key=_build_sort_key))

    def __len__(self) -> int:
        return len(self._tables)

    def __repr__(self) -> str:
        return f"SsnDatabase(builds={len(self)}, entries={self.entry_count})"

    # -- mutation -----------------------------------------------------------
    def add_table(self, build_id: str, table: Mapping[int, str], *, arch: str = "x64", source: str = "",
                  on_conflict: str = "error") -> None:
        """Add (or extend) the table of ``build_id``.

        When the build already exists the entries are merged SSN by SSN; an
        SSN that maps to a different name is handled by ``on_conflict``:
        ``"error"`` (raise :class:`ValueError`, nothing is changed),
        ``"override"`` (new name wins) or ``"keep"`` (existing name wins).
        """
        if on_conflict not in CONFLICT_POLICIES:
            raise ValueError(f"on_conflict must be one of {CONFLICT_POLICIES}")
        if not isinstance(build_id, str) or not _BUILD_RE.match(build_id):
            raise ValueError(f"invalid build id {build_id!r}")
        if arch not in TABLE_ARCHES:
            raise ValueError(f"invalid table arch {arch!r}; expected one of {TABLE_ARCHES}")
        if not isinstance(source, str) or len(source) > _SOURCE_MAX:
            raise ValueError("source must be a string of at most 512 characters")
        if not isinstance(table, MappingABC) or not table:
            raise ValueError(f"table for {build_id!r} must be a non-empty mapping")
        clean: Dict[int, str] = {}
        for ssn, name in table.items():
            if isinstance(ssn, bool) or not isinstance(ssn, int) or not 0 <= ssn <= MAX_SSN:
                raise ValueError(f"invalid SSN {ssn!r} in {build_id!r}")
            if not isinstance(name, str) or not _NAME_RE.match(name):
                raise ValueError(f"invalid syscall name {name!r} for SSN {ssn:#x} in {build_id!r}")
            clean[ssn] = name
        existing = self._tables.get(build_id)
        if existing is None:
            if len(self._tables) >= MAX_BUILDS:
                raise ValueError(f"a database holds at most {MAX_BUILDS} builds")
            self._tables[build_id] = dict(sorted(clean.items()))
            self._info[build_id] = BuildInfo(arch, source)
            return
        info = self._info[build_id]
        if info.arch != arch:
            raise ValueError(f"build {build_id!r} is already registered with arch {info.arch!r}")
        conflicts = sorted(ssn for ssn, name in clean.items() if existing.get(ssn, name) != name)
        if conflicts and on_conflict == "error":
            first = conflicts[0]
            raise ValueError(f"build {build_id!r}: SSN {first:#x} is {existing[first]!r} but the new table says "
                             f"{clean[first]!r} ({len(conflicts)} conflicting entries)")
        for ssn, name in clean.items():
            if ssn not in existing or on_conflict == "override":
                existing[ssn] = name
        self._tables[build_id] = dict(sorted(existing.items()))
        merged_source = _merge_sources(info.source, source)
        self._info[build_id] = BuildInfo(arch, merged_source)

    def copy(self) -> "SsnDatabase":
        other = SsnDatabase()
        other._tables = {b: dict(t) for b, t in self._tables.items()}
        other._info = dict(self._info)
        return other

    def without(self, build_id: str) -> "SsnDatabase":
        """A copy without the table of ``build_id`` (:class:`KeyError` when the build is unknown)."""
        if build_id not in self._tables:
            raise KeyError(build_id)
        other = self.copy()
        del other._tables[build_id]
        del other._info[build_id]
        return other

    # -- queries ------------------------------------------------------------
    @property
    def entry_count(self) -> int:
        return sum(len(t) for t in self._tables.values())

    def info(self, build_id: str) -> BuildInfo:
        return self._info[build_id]

    def builds(self, arch: Optional[str] = None) -> List[str]:
        """Build ids (natural sort order), optionally only those with numbering ``arch``."""
        return [b for b in self if arch is None or self._info[b].arch == arch]

    def match_builds(self, query: str, arch: Optional[str] = None) -> List[str]:
        """Build ids selected by ``query``.

        Accepted forms: an exact build id, a version prefix (``"10.0.26100"``),
        a full version (``"10.0.26100.9818"``), a build number (``"26100"``) or
        build.revision (``"26100.9818"``).  An empty query selects all builds.
        """
        q = (query or "").strip()
        candidates = self.builds(arch)
        if not q:
            return candidates
        if q in candidates:
            return [q]
        matched = []
        for build_id in candidates:
            version = build_id.split("-", 1)[0]
            parts = version.split(".")
            if (build_id.startswith(q + ".") or build_id.startswith(q + "-") or version == q
                    or (len(parts) >= 3 and parts[2] == q) or (len(parts) >= 4 and ".".join(parts[2:4]) == q)):
                matched.append(build_id)
        return matched

    def resolve(self, ssn: int, *, arch: str = "x64", builds: Optional[Iterable[str]] = None) -> Resolution:
        """Names that ``ssn`` has in the selected builds of numbering ``arch``."""
        selected = self.builds(arch) if builds is None else [
            b for b in builds if b in self._tables and self._info[b].arch == arch]
        support: Dict[str, List[str]] = {}
        considered = 0
        for build_id in selected:
            name = self._tables[build_id].get(ssn)
            if name is None:
                continue
            considered += 1
            support.setdefault(name, []).append(build_id)
        names = tuple(sorted(support, key=lambda n: (-len(support[n]), n)))
        return Resolution(names, MappingProxyType({n: tuple(b) for n, b in support.items()}), considered)

    def lookup(self, ssn: int, build: Optional[str] = None, arch: str = "x64") -> List[str]:
        """Candidate names for ``ssn`` (best first); ``build`` is a :meth:`match_builds` query."""
        builds = None if build is None else self.match_builds(build, arch)
        return list(self.resolve(ssn, arch=arch, builds=builds).names)

    def ssns_for(self, name: str, build: Optional[str] = None, arch: str = "x64") -> Dict[str, int]:
        """``{build_id: ssn}`` for a syscall name (``Zw`` and ``Nt`` spellings are equivalent)."""
        wanted = canonical_name(name)
        builds = self.builds(arch) if build is None else self.match_builds(build, arch)
        out: Dict[str, int] = {}
        for build_id in builds:
            for ssn, entry in self._tables[build_id].items():
                if entry == wanted:
                    out[build_id] = ssn
                    break
        return out

    def ambiguities(self, arch: str = "x64") -> Dict[int, Dict[str, Tuple[str, ...]]]:
        """SSNs that map to different names in different builds: ``{ssn: {name: (build ids)}}``."""
        seen: Dict[int, Dict[str, List[str]]] = {}
        for build_id in self.builds(arch):
            for ssn, name in self._tables[build_id].items():
                seen.setdefault(ssn, {}).setdefault(name, []).append(build_id)
        return {ssn: {n: tuple(b) for n, b in sorted(names.items())}
                for ssn, names in sorted(seen.items()) if len(names) > 1}

    # -- serialization --------------------------------------------------------
    def to_dict(self) -> dict:
        return {
            "format": FORMAT_NAME,
            "version": FORMAT_VERSION,
            "builds": {
                build_id: {
                    "arch": self._info[build_id].arch,
                    "source": self._info[build_id].source,
                    "ssns": {str(ssn): name for ssn, name in sorted(self._tables[build_id].items())},
                }
                for build_id in self
            },
        }

    def to_json_bytes(self) -> bytes:
        return json.dumps(self.to_dict(), separators=(",", ":"), ensure_ascii=True).encode("ascii")

    def to_gzip_bytes(self) -> bytes:
        return gzip.compress(self.to_json_bytes(), compresslevel=9, mtime=0)

    @classmethod
    def from_dict(cls, obj: object) -> "SsnDatabase":
        if not isinstance(obj, dict):
            raise ParseError("SSN database must be a JSON object")
        if obj.get("format") != FORMAT_NAME:
            raise ParseError(f"not an SSN database (format is {obj.get('format')!r})")
        version = obj.get("version")
        if isinstance(version, bool) or version != FORMAT_VERSION:
            raise ParseError(f"unsupported SSN database version {version!r}")
        builds = obj.get("builds")
        if not isinstance(builds, dict):
            raise ParseError("'builds' must be an object")
        if len(builds) > MAX_BUILDS:
            raise ParseError(f"{len(builds)} builds; the cap is {MAX_BUILDS}")
        db = cls()
        for build_id, entry in builds.items():
            if not isinstance(entry, dict):
                raise ParseError(f"build {build_id!r} must be an object")
            arch, source, ssns = entry.get("arch"), entry.get("source", ""), entry.get("ssns")
            if not isinstance(ssns, dict):
                raise ParseError(f"build {build_id!r}: 'ssns' must be an object")
            table: Dict[int, str] = {}
            for key, name in ssns.items():
                if not _SSN_KEY_RE.match(key):
                    raise ParseError(f"build {build_id!r}: SSN key {key!r} is not a canonical decimal number")
                table[int(key)] = name
            try:
                db.add_table(build_id, table, arch=arch, source=source)  # type: ignore[arg-type]
            except ValueError as exc:
                raise ParseError(str(exc)) from None
        return db

    @classmethod
    def from_json_bytes(cls, blob: bytes) -> "SsnDatabase":
        if len(blob) > MAX_DB_BYTES:
            raise ParseError(f"SSN database is larger than {MAX_DB_BYTES:#x} bytes")
        # A few KiB of "[{},{},...]" would otherwise build millions of objects before from_dict rejects them.
        if blob.count(b"{") + blob.count(b"[") > MAX_JSON_CONTAINERS:
            raise ParseError("SSN database JSON holds more objects/arrays than a valid database can; "
                             "it was not parsed")
        try:
            obj = json.loads(blob.decode("utf-8"))
        except (ValueError, RecursionError, MemoryError) as exc:
            raise ParseError(f"invalid SSN database JSON: {exc}") from None
        return cls.from_dict(obj)

    @classmethod
    def from_gzip_bytes(cls, blob: bytes) -> "SsnDatabase":
        if len(blob) > MAX_DB_BYTES:
            raise ParseError(f"compressed SSN database is larger than {MAX_DB_BYTES:#x} bytes")
        return cls.from_json_bytes(_gunzip_capped(blob, MAX_DB_BYTES))

    @classmethod
    def from_bytes(cls, blob: bytes) -> "SsnDatabase":
        """Parse gzip-compressed or plain JSON (detected by the gzip magic)."""
        blob = bytes(blob)
        return cls.from_gzip_bytes(blob) if blob[:2] == _GZIP_MAGIC else cls.from_json_bytes(blob)


def merge_tables(tables: Union[SsnDatabase, Mapping[str, Mapping[int, str]],
                               Iterable[Union[SsnDatabase, Mapping[str, Mapping[int, str]]]]],
                 *, on_conflict: str = "error") -> SsnDatabase:
    """Combine databases / ``{build_id: {ssn: name}}`` mappings into a new :class:`SsnDatabase`.

    Builds present in several sources are merged SSN by SSN (see
    :meth:`SsnDatabase.add_table` for ``on_conflict``).  SSNs that map to
    different names *across* builds are reported by
    :meth:`SsnDatabase.ambiguities` and lower the scanner's confidence.
    Plain mappings are treated as x64 numbering.
    """
    sources = [tables] if isinstance(tables, MappingABC) else list(tables)
    merged = SsnDatabase()
    for source in sources:
        if isinstance(source, SsnDatabase):
            for build_id in source:
                info = source.info(build_id)
                merged.add_table(build_id, source[build_id], arch=info.arch, source=info.source,
                                 on_conflict=on_conflict)
        elif isinstance(source, MappingABC):
            for build_id, table in source.items():
                merged.add_table(build_id, table, on_conflict=on_conflict)
        else:
            raise TypeError(f"cannot merge {type(source).__name__}")
    return merged


def load_default_database() -> SsnDatabase:
    """An empty :class:`SsnDatabase`: no SSN table is bundled with the plugin.

    SSN tables are built at run time from the ``ntdll.dll`` / ``win32u.dll`` files the user
    provides (:func:`.syscall_dll.analyze_syscall_dll`) or loaded from database files the user
    wrote.  This function only keeps callers of the earlier core API working; each call returns
    a new, independent database and reads no file.
    """
    return SsnDatabase()
