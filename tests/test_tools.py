"""tools/build_ssn_database.py: writes an SSN database file from DLL files the user supplies."""

import importlib.util
from pathlib import Path

from syscall_resolver.core.ssn_table import SsnDatabase
from synth import ntdll_x64

ROOT = Path(__file__).resolve().parent.parent


def load_tool():
    spec = importlib.util.spec_from_file_location("build_ssn_database", ROOT / "tools" / "build_ssn_database.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_build_ssn_database_from_synthetic_dlls(tmp_path, capsys):
    tool = load_tool()
    old = tmp_path / "ntdll-old.dll"
    old.write_bytes(ntdll_x64([(0, "AccessCheck"), (1, "Close")], version=(10, 0, 65000, 1)).data)
    new = tmp_path / "ntdll-new.dll"
    new.write_bytes(ntdll_x64([(0, "AccessCheck"), (1, "LabOpen")], version=(10, 0, 65000, 2)).data)
    out = tmp_path / "lab.json.gz"
    assert tool.main(["build_ssn_database.py", str(out), str(old), str(new)]) == 0
    db = SsnDatabase.from_bytes(out.read_bytes())
    assert db.builds() == ["10.0.65000.1-x64", "10.0.65000.2-x64"]
    assert dict(db["10.0.65000.2-x64"]) == {0: "NtAccessCheck", 1: "NtLabOpen"}
    assert out.read_bytes()[:2] == b"\x1f\x8b"  # gzip unless the name ends in .json
    printed = capsys.readouterr().out
    assert "wrote lab.json.gz: 2 builds, 4 entries" in printed and "ambiguous SSNs (x64): 1" in printed
    assert "ntdll-old.dll: ntdll.dll 10.0.65000.1 sha256=" in printed and str(tmp_path) not in printed
    plain = tmp_path / "lab.JSON"
    assert tool.main(["build_ssn_database.py", str(plain), str(old)]) == 0
    assert plain.read_bytes()[:1] == b"{"
    assert SsnDatabase.from_bytes(plain.read_bytes()).builds() == ["10.0.65000.1-x64"]


def test_build_ssn_database_usage(capsys):
    assert load_tool().main(["build_ssn_database.py"]) == 2
    assert "Usage" in capsys.readouterr().out
