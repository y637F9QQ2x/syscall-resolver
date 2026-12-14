"""Scan bytes for syscall stubs and resolve their SSNs to names."""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Dict, Iterable, List, Optional, Tuple

from .reader import BytesLike
from .ssn_table import SsnDatabase
from .stubs import (KIND_DIRECT, KIND_HOOKED, KIND_INDIRECT, KIND_INT2E, KIND_SYSENTER, KIND_WOW64, SyscallStub,
                    detect_stubs)

__all__ = [
    "TABLE_ARCH_FOR_KIND",
    "UNRESOLVED_FACTOR",
    "ResolvedSyscall",
    "resolve_stub",
    "resolve_stubs",
    "scan_syscalls",
    "select_builds",
]

#: SSN numberings consulted for each stub kind, in order.  WoW64 stubs carry
#: native x64 numbers, so x64 tables are the fallback for them.
TABLE_ARCH_FOR_KIND = MappingProxyType({
    KIND_DIRECT: ("x64",),
    KIND_INDIRECT: ("x64",),
    KIND_HOOKED: ("x64",),
    KIND_WOW64: ("wow64", "x64"),
    KIND_SYSENTER: ("x86",),
    KIND_INT2E: ("x86",),
})
#: Confidence multiplier for a known SSN that no selected table defines.
UNRESOLVED_FACTOR = 0.5


@dataclass
class ResolvedSyscall:
    """A stub plus its candidate names.

    ``confidence`` = stub pattern score x name agreement: the fraction of the
    selected builds defining this SSN that agree on ``names[0]`` (1.0 for
    run-time SSNs, :data:`UNRESOLVED_FACTOR` when no table defines the SSN).
    It is a heuristic ranking value, not a calibrated probability.
    ``builds`` are the builds that agree with ``names[0]`` and ``table_arch``
    is the numbering that produced the names (``None`` when unresolved).
    """

    offset: int
    ssn: int
    names: List[str]
    kind: str
    confidence: float
    address: int = 0
    instruction_bytes: bytes = b""
    detail: str = ""
    builds: List[str] = field(default_factory=list)
    table_arch: Optional[str] = None

    @property
    def name(self) -> Optional[str]:
        return self.names[0] if self.names else None

    @property
    def ssn_known(self) -> bool:
        return self.ssn >= 0

    @property
    def ambiguous(self) -> bool:
        return len(self.names) > 1


def select_builds(db: SsnDatabase, build: Optional[str]) -> Optional[List[str]]:
    """Builds selected by a :meth:`SsnDatabase.match_builds` query; ``None`` means all.

    Raises :class:`ValueError` when a non-empty query matches nothing.
    """
    if build is None or not build.strip():
        return None
    matched = db.match_builds(build)
    if not matched:
        raise ValueError(f"no SSN table matches build {build!r}; known builds: {', '.join(db.builds()) or 'none'}")
    return matched


_Lookup = Tuple[List[str], List[str], float, Optional[str]]


def _lookup(stub: SyscallStub, db: SsnDatabase, builds: Optional[List[str]]) -> _Lookup:
    """``(names, agreeing builds, agreement factor, table arch)`` for ``stub``."""
    if stub.ssn_known and stub.kind in TABLE_ARCH_FOR_KIND:
        for arch in TABLE_ARCH_FOR_KIND[stub.kind]:
            resolution = db.resolve(stub.ssn, arch=arch, builds=builds)
            if resolution.names:
                names = list(resolution.names)
                return names, list(resolution.support[names[0]]), resolution.agreement, arch
        return [], [], UNRESOLVED_FACTOR, None
    return [], [], 1.0, None


def resolve_stub(stub: SyscallStub, db: SsnDatabase, builds: Optional[List[str]] = None,
                 base: int = 0) -> ResolvedSyscall:
    return _resolved(stub, _lookup(stub, db, builds), base)


def _resolved(stub: SyscallStub, lookup: _Lookup, base: int) -> ResolvedSyscall:
    names, agreeing, factor, table_arch = lookup
    return ResolvedSyscall(
        offset=stub.offset,
        ssn=stub.ssn,
        names=names,
        kind=stub.kind,
        confidence=round(stub.score * factor, 4),
        address=base + stub.offset,
        instruction_bytes=stub.instruction_bytes,
        detail=stub.detail,
        builds=agreeing,
        table_arch=table_arch,
    )


def _builds_to_consult(db: SsnDatabase, build: Optional[str]) -> List[str]:
    """:func:`select_builds`, with "all builds" listed once instead of re-sorted for every stub."""
    selected = select_builds(db, build)
    return db.builds() if selected is None else selected


def _resolve_all(stubs: Iterable[SyscallStub], db: SsnDatabase, builds: List[str], base: int,
                 min_confidence: float) -> List[ResolvedSyscall]:
    """:func:`resolve_stub` for every stub, looking each (kind, SSN) up once.

    A database lookup walks every selected build, so repeating it per stub made a scan cost
    O(stubs x builds).  Findings that share a (kind, SSN) also share their ``names`` and ``builds``
    lists instead of each holding a copy of every candidate name and build id; treat them as read-only.
    """
    memo: Dict[Tuple[str, int], _Lookup] = {}
    results: List[ResolvedSyscall] = []
    for stub in stubs:
        key = (stub.kind, stub.ssn)
        lookup = memo.get(key)
        if lookup is None:
            lookup = memo[key] = _lookup(stub, db, builds)
        result = _resolved(stub, lookup, base)
        if result.confidence >= min_confidence:
            results.append(result)
    return results


def resolve_stubs(stubs: Iterable[SyscallStub], db: SsnDatabase, build: Optional[str] = None, *, base: int = 0,
                  min_confidence: float = 0.0) -> List[ResolvedSyscall]:
    return _resolve_all(stubs, db, _builds_to_consult(db, build), base, min_confidence)


def scan_syscalls(data: BytesLike, arch: str, db: SsnDatabase, build: Optional[str] = None, *, base: int = 0,
                  min_confidence: float = 0.0, recover_hooked: bool = True,
                  find_resolvers: bool = True) -> List[ResolvedSyscall]:
    """Detect stubs in ``data`` (see :func:`.stubs.detect_stubs`) and resolve them against ``db``.

    ``build`` restricts name resolution to the builds matched by
    :meth:`SsnDatabase.match_builds`; an unmatched non-empty ``build`` raises
    :class:`ValueError`.  ``base`` is the address of ``data[0]``; it is added
    to every ``offset`` to form ``address``.
    """
    builds = _builds_to_consult(db, build)
    stubs = detect_stubs(data, arch, base=base, recover_hooked=recover_hooked, find_resolvers=find_resolvers)
    return _resolve_all(stubs, db, builds, base, min_confidence)
