"""Build an SSN table from a system-call DLL (``ntdll.dll`` or ``win32u.dll``).

Two independent sources are combined:

* **stubs** -- the ``mov eax, SSN`` immediate decoded from the code of every
  exported ``Nt*``/``Zw*`` function (works for ntdll and win32u);
* **sorted Zw** -- the position of each ``Zw*`` export when sorted by address
  (ntdll only; see :func:`.ssn_table.build_ssn_table`).

Decoded stubs are authoritative.  When the two sources never disagree and the
stubs confirm at least half of the sorted-Zw entries, sorted-Zw entries fill
SSNs whose user-mode stub is not a system call (x64 ``NtQuerySystemTime`` is
a jump to ``RtlQuerySystemTime``).  Without any decodable stub (for example a
memory image whose stubs are all hooked) the sorted-Zw table is used alone.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple

from .errors import ParseError
from .pe_exports import (MACHINE_AMD64, MACHINE_I386, MAX_PE_BYTES, parse_export_directory, parse_pe_image,
                         scan_file_version)
from .reader import BytesLike, as_bytes
from .ssn_table import SsnDatabase, build_ssn_table, canonical_name, is_valid_name
from .stubs import KIND_DIRECT, KIND_INT2E, KIND_SYSENTER, KIND_WOW64, MAX_STUB_SPAN, match_stub_at

__all__ = ["SyscallDllTable", "analyze_syscall_dll", "default_build_id", "tables_to_database"]

_EXPORT_KINDS = (KIND_DIRECT, KIND_SYSENTER, KIND_INT2E, KIND_WOW64)
_SANITIZE = re.compile(r"[^A-Za-z0-9._+\-]+")


@dataclass(frozen=True)
class SyscallDllTable:
    """Result of :func:`analyze_syscall_dll`.

    ``arch`` is the SSN numbering the table belongs to: ``"x64"`` for x64
    DLLs, ``"wow64"`` for 32-bit DLLs whose stubs enter WoW64 (the low 16 bits
    are the native x64 numbers), ``"x86"`` for native 32-bit Windows
    (``sysenter``/``int 2Eh`` stubs).  ``mismatches`` lists ``(name, sorted_ssn,
    stub_ssn)`` where the two sources disagree; ``conflicts`` lists
    ``(ssn, kept_name, dropped_name)`` when two exports decode to one SSN.
    ``rejected_names`` lists the (canonical) export names left out of ``ssns``
    because :class:`.ssn_table.SsnDatabase` does not accept them as system-call
    names; ``version_scan_capped`` is true when the version-resource scan gave up
    after :data:`.pe_exports.MAX_VERSION_CANDIDATES` signature hits, so a
    ``file_version`` of ``None`` does not prove that the DLL has no version.
    """

    build_id: str
    arch: str
    ssns: Dict[int, str]
    dll_name: Optional[str]
    file_version: Optional[str]
    machine: int
    method: str
    decoded_stubs: int
    stub_kinds: Dict[str, int] = field(default_factory=dict)
    filled_from_sorted: Tuple[str, ...] = ()
    mismatches: Tuple[Tuple[str, int, int], ...] = ()
    conflicts: Tuple[Tuple[int, str, str], ...] = ()
    rejected_names: Tuple[str, ...] = ()
    version_scan_capped: bool = False


def default_build_id(file_version: Optional[str], arch: str, dll_name: Optional[str], timestamp: int) -> str:
    """``"<file version>-<arch>"``, or ``"<dll>-<timestamp>-<arch>"`` without a version resource."""
    if file_version:
        raw = f"{file_version}-{arch}"
    else:
        stem = (dll_name or "pe").lower().rsplit(".", 1)[0] or "pe"
        raw = f"{stem}-{timestamp:08x}-{arch}"
    cleaned = _SANITIZE.sub("_", raw).strip("._+-") or "pe"
    return cleaned[:96]


def analyze_syscall_dll(data: BytesLike, *, mapped: bool = False, build_id: Optional[str] = None) -> SyscallDllTable:
    """Extract ``{ssn: name}`` from an ntdll/win32u image (file layout unless ``mapped``)."""
    buf = as_bytes(data, limit=MAX_PE_BYTES, what="PE input")
    image = parse_pe_image(buf, mapped=mapped)
    if image.machine == MACHINE_AMD64:
        stub_arch = "x64"
    elif image.machine == MACHINE_I386:
        stub_arch = "x86"
    else:
        raise ParseError(f"unsupported PE machine {image.machine:#06x}; only x64 and x86 are handled")
    directory = parse_export_directory(buf, image=image)

    decoded: Dict[str, int] = {}
    bad_names = set()
    kinds: Counter = Counter()
    for export in directory.exports:
        name = export.name
        if export.forwarder is not None or len(name) <= 2 or not (name.startswith("Nt") or name.startswith("Zw")):
            continue
        span = image.rva_span(export.rva)
        if span is None:
            continue
        offset, available = span
        window = buf[offset:offset + min(available, MAX_STUB_SPAN)]
        stub = match_stub_at(window, 0, stub_arch)
        if stub is None or not stub.ssn_known or stub.kind not in _EXPORT_KINDS:
            continue
        kinds[stub.kind] += 1
        nt_name = canonical_name(name)
        previous = decoded.get(nt_name)
        if previous is not None and previous != stub.ssn:
            bad_names.add(nt_name)  # Nt and Zw spellings decode differently: trust neither
        decoded[nt_name] = stub.ssn
    for name in bad_names:
        decoded.pop(name, None)

    if stub_arch == "x64":
        arch = "x64"
    elif kinds[KIND_WOW64] > kinds[KIND_SYSENTER] + kinds[KIND_INT2E]:
        arch = "wow64"
    else:
        arch = "x86"

    from_stubs: Dict[int, str] = {}
    conflicts = []
    for name, ssn in sorted(decoded.items()):
        kept = from_stubs.get(ssn)
        if kept is None:
            from_stubs[ssn] = name
        else:
            conflicts.append((ssn, kept, name))

    from_sorted = build_ssn_table(directory.exports)
    sorted_by_name = {name: ssn for ssn, name in from_sorted.items()}
    mismatches = tuple(sorted((name, sorted_by_name[name], ssn) for name, ssn in decoded.items()
                              if name in sorted_by_name and sorted_by_name[name] != ssn))

    filled = []
    if from_stubs:
        table = dict(from_stubs)
        method = "stubs"
        confirmed = sum(1 for name, ssn in decoded.items() if sorted_by_name.get(name) == ssn)
        # Fill gaps only when the stubs confirm the sorted order for at least half of it and contradict none.
        if from_sorted and not mismatches and confirmed * 2 >= len(from_sorted):
            known = set(table.values()) | bad_names
            for ssn, name in sorted(from_sorted.items()):
                if ssn not in table and name not in known:
                    table[ssn] = name
                    filled.append(name)
            if filled:
                method = "stubs+sorted-zw"
    else:
        table = dict(from_sorted)
        method = "sorted-zw" if table else "none"

    # A name the SSN database refuses would make it reject the whole table: leave such names out.
    rejected = tuple(sorted({name for name in table.values() if not is_valid_name(name)}))
    if rejected:
        table = {ssn: name for ssn, name in table.items() if is_valid_name(name)}
        filled = [name for name in filled if is_valid_name(name)]
        if method == "stubs+sorted-zw" and not filled:
            method = "stubs"
        if not table:
            method = "none"
    file_version, version_capped = scan_file_version(buf, image)
    return SyscallDllTable(
        build_id=build_id or default_build_id(file_version, arch, directory.dll_name, image.timestamp),
        arch=arch,
        ssns=dict(sorted(table.items())),
        dll_name=directory.dll_name,
        file_version=file_version,
        machine=image.machine,
        method=method,
        decoded_stubs=sum(kinds.values()),
        stub_kinds=dict(kinds),
        filled_from_sorted=tuple(filled),
        mismatches=mismatches,
        conflicts=tuple(conflicts),
        rejected_names=rejected,
        version_scan_capped=version_capped,
    )


def tables_to_database(tables, *, on_conflict: str = "error") -> SsnDatabase:
    """Merge :class:`SyscallDllTable` results into a new :class:`SsnDatabase` (empty tables are skipped)."""
    db = SsnDatabase()
    for table in tables:
        if table.ssns:
            db.add_table(table.build_id, table.ssns, arch=table.arch, source=(table.dll_name or "").lower(),
                         on_conflict=on_conflict)
    return db
