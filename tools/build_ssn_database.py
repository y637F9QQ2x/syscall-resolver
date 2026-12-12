"""Build an SSN database file from your own syscall DLLs (development helper; never used at run time).

Usage::

    python tools/build_ssn_database.py OUTPUT.json.gz DLL [DLL ...]

Every DLL (``ntdll.dll`` / ``win32u.dll`` of any Windows version, from System32
for x64 numbering or SysWOW64 for WoW64 numbering) is analysed with the
plugin's own core code; tables of the same file version are merged into one
build.  The output is the file format that *Load SSN Table From File...* and
the ``databasePaths`` setting read: gzip-compressed JSON, or plain JSON when
OUTPUT ends in ``.json``.  It is deterministic (sorted keys, gzip mtime 0), and
a summary of every input (file version, SHA-256, entry count) is printed.

No SSN table ships with the plugin; this script only processes files you
supply, on your machine.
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
        raise SystemExit(f"expected exactly one plugin package next to tools/, found {packages}")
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
        print(f"{path.name}: {table.dll_name} {table.file_version} sha256={hashlib.sha256(blob).hexdigest()} "
              f"build={table.build_id} arch={table.arch} entries={len(table.ssns)} method={table.method} "
              f"decoded={table.decoded_stubs} filled={list(table.filled_from_sorted)} "
              f"mismatches={len(table.mismatches)} conflicts={len(table.conflicts)}")
    db = syscall_dll.tables_to_database(tables)
    blob = db.to_json_bytes() if output.name.lower().endswith(".json") else db.to_gzip_bytes()
    output.write_bytes(blob)
    print(f"wrote {output.name}: {len(db)} builds, {db.entry_count} entries, {len(blob)} bytes")
    for arch in ("x64", "wow64", "x86"):
        ambiguous = db.ambiguities(arch)
        if ambiguous:
            print(f"ambiguous SSNs ({arch}): {len(ambiguous)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
