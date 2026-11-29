"""Regenerate the bundled SSN database from syscall DLLs (development tool; not used at run time).

Usage::

    python tools/gen_default_table.py OUTPUT.json.gz DLL [DLL ...]

Every DLL (``ntdll.dll`` / ``win32u.dll``, any version) is analysed with the
plugin's own core code; tables of the same file version are merged.  A
summary of every input is printed so it can be recorded in PROVENANCE.md.
The output is deterministic (sorted keys, gzip mtime 0).
"""

from __future__ import annotations

import hashlib
import importlib
import sys
from pathlib import Path


def _core(module: str):
    """Import ``<package>.core.<module>`` without hard-coding the package name."""
    root = Path(__file__).resolve().parent.parent
    packages = sorted(p.parent.parent.name for p in root.glob("*/core/syscall_dll.py"))
    if len(packages) != 1:
        raise SystemExit(f"expected exactly one plugin package under {root}, found {packages}")
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    return importlib.import_module(f"{packages[0]}.core.{module}")


def main(argv: list) -> int:
    if len(argv) < 3:
        print(__doc__)
        return 2
    syscall_dll = _core("syscall_dll")
    output = Path(argv[1])
    tables = []
    for name in argv[2:]:
        path = Path(name)
        blob = path.read_bytes()
        table = syscall_dll.analyze_syscall_dll(blob)
        tables.append(table)
        print(f"{path}: {table.dll_name} {table.file_version} sha256={hashlib.sha256(blob).hexdigest()} "
              f"build={table.build_id} arch={table.arch} entries={len(table.ssns)} method={table.method} "
              f"decoded={table.decoded_stubs} filled={list(table.filled_from_sorted)} "
              f"mismatches={len(table.mismatches)} conflicts={len(table.conflicts)}")
    db = syscall_dll.tables_to_database(tables)
    db.save(output)
    print(f"wrote {output}: {len(db)} builds, {db.entry_count} entries, {output.stat().st_size} bytes")
    for arch in ("x64", "wow64", "x86"):
        ambiguous = db.ambiguities(arch)
        if ambiguous:
            print(f"ambiguous SSNs ({arch}): {len(ambiguous)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
