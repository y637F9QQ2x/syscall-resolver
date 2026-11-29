"""Tests for core.ssn_table: building, merging, lookups, storage and the bundled database."""

import gzip
import json

import pytest

from syscall_resolver.core import ssn_table as T
from syscall_resolver.core.errors import ParseError
from syscall_resolver.core.pe_exports import PEExport

B1, B2, B3 = "10.0.19041.1-x64", "10.0.22621.1-x64", "10.0.26100.1-x64"


def db3():
    db = T.SsnDatabase()
    db.add_table(B1, {0x18: "NtAllocateVirtualMemory", 0x50: "NtProtectVirtualMemory", 0x1000: "NtUserGetMessage"},
                 source="ntdll.dll")
    db.add_table(B2, {0x18: "NtAllocateVirtualMemory", 0x50: "NtProtectVirtualMemory", 0x1000: "NtUserA"})
    db.add_table(B3, {0x18: "NtAllocateVirtualMemory", 0x50: "NtCreateThing", 0x1000: "NtUserA"})
    db.add_table("10.0.26100.1-wow64", {0x1EA: "NtWow64AllocateVirtualMemory64"}, arch="wow64")
    return db


# --------------------------------------------------------------------------- build_ssn_table


def test_zw_exports_sorted_by_rva():
    exports = [
        PEExport("ZwClose", 3, 0x3000),
        PEExport("NtClose", 4, 0x3000),
        PEExport("ZwAccessCheck", 1, 0x1000),
        PEExport("RtlAllocateHeap", 9, 0x500),
        PEExport("ZwWorkerFactoryWorkerReady", 2, 0x2000),
        PEExport("ZwForwarded", 5, 0x100, forwarder="OTHER.ZwForwarded"),
        PEExport("Zw", 6, 0x50),
    ]
    assert T.build_ssn_table(exports) == {0: "NtAccessCheck", 1: "NtWorkerFactoryWorkerReady", 2: "NtClose"}


def test_aliases_at_one_address_count_once():
    exports = [PEExport("ZwB", 1, 0x10), PEExport("ZwA", 2, 0x10), PEExport("ZwC", 3, 0x20)]
    assert T.build_ssn_table(exports) == {0: "NtA", 1: "NtC"}


def test_build_ssn_table_cap(monkeypatch):
    monkeypatch.setattr(T, "MAX_SSN", 2)
    with pytest.raises(ParseError):
        T.build_ssn_table([PEExport(f"Zw{i}", i, i) for i in range(5)])


def test_canonical_name():
    assert T.canonical_name("ZwClose") == "NtClose"
    assert T.canonical_name("NtClose") == "NtClose"
    assert T.canonical_name("Zw") == "Zw"


# --------------------------------------------------------------------------- SsnDatabase


def test_mapping_protocol_and_natural_order():
    db = T.SsnDatabase({"10.0.9200.1-x64": {1: "NtA"}, "10.0.26100.1-x64": {1: "NtA"}})
    assert list(db) == ["10.0.9200.1-x64", "10.0.26100.1-x64"]
    assert len(db) == 2 and "10.0.9200.1-x64" in db
    assert dict(db["10.0.9200.1-x64"]) == {1: "NtA"}
    with pytest.raises(TypeError):
        db["10.0.9200.1-x64"][2] = "NtB"  # read-only view
    assert db == T.SsnDatabase({"10.0.26100.1-x64": {1: "NtA"}, "10.0.9200.1-x64": {1: "NtA"}})
    assert repr(db) == "SsnDatabase(builds=2, entries=2)"


@pytest.mark.parametrize("kwargs, message", [
    ({"build_id": "", "table": {1: "NtA"}}, "invalid build id"),
    ({"build_id": "a b", "table": {1: "NtA"}}, "invalid build id"),
    ({"build_id": 5, "table": {1: "NtA"}}, "invalid build id"),
    ({"build_id": "b", "table": {1: "NtA"}, "arch": "arm64"}, "invalid table arch"),
    ({"build_id": "b", "table": {1: "NtA"}, "source": 3}, "source"),
    ({"build_id": "b", "table": {1: "NtA"}, "source": "x" * 513}, "source"),
    ({"build_id": "b", "table": {}}, "non-empty"),
    ({"build_id": "b", "table": [(1, "NtA")]}, "non-empty"),
    ({"build_id": "b", "table": {True: "NtA"}}, "invalid SSN"),
    ({"build_id": "b", "table": {"1": "NtA"}}, "invalid SSN"),
    ({"build_id": "b", "table": {0x10000: "NtA"}}, "invalid SSN"),
    ({"build_id": "b", "table": {-1: "NtA"}}, "invalid SSN"),
    ({"build_id": "b", "table": {1: "1Nt"}}, "invalid syscall name"),
    ({"build_id": "b", "table": {1: "Nt A"}}, "invalid syscall name"),
    ({"build_id": "b", "table": {1: None}}, "invalid syscall name"),
    ({"build_id": "b", "table": {1: "NtA"}, "on_conflict": "merge"}, "on_conflict"),
])
def test_add_table_validation(kwargs, message):
    with pytest.raises(ValueError, match=message):
        T.SsnDatabase().add_table(**kwargs)


def test_merge_same_build_and_conflict_policies():
    db = T.SsnDatabase()
    db.add_table(B1, {1: "NtA", 2: "NtB"}, source="ntdll.dll")
    db.add_table(B1, {3: "NtUserC", 2: "NtB"}, source="win32u.dll")
    assert dict(db[B1]) == {1: "NtA", 2: "NtB", 3: "NtUserC"}
    assert db.info(B1).source == "ntdll.dll+win32u.dll"
    with pytest.raises(ValueError, match="SSN 0x2 is 'NtB'"):
        db.add_table(B1, {2: "NtOther", 4: "NtD"})
    assert 4 not in db[B1]  # a rejected merge changes nothing
    db.add_table(B1, {2: "NtOther", 4: "NtD"}, on_conflict="keep")
    assert (db[B1][2], db[B1][4]) == ("NtB", "NtD")
    db.add_table(B1, {2: "NtOther"}, on_conflict="override", source="ntdll.dll")
    assert db[B1][2] == "NtOther" and db.info(B1).source == "ntdll.dll+win32u.dll"
    with pytest.raises(ValueError, match="already registered with arch"):
        db.add_table(B1, {5: "NtE"}, arch="x86")


def test_build_cap(monkeypatch):
    monkeypatch.setattr(T, "MAX_BUILDS", 1)
    db = T.SsnDatabase({B1: {1: "NtA"}})
    db.add_table(B1, {2: "NtB"})  # extending an existing build is fine
    with pytest.raises(ValueError, match="at most"):
        db.add_table(B2, {1: "NtA"})


def test_builds_and_matching():
    db = db3()
    assert db.builds() == [B1, B2, "10.0.26100.1-wow64", B3]
    assert db.builds("x64") == [B1, B2, B3] and db.builds("wow64") == ["10.0.26100.1-wow64"]
    assert db.match_builds(B2) == [B2]
    assert db.match_builds("22621") == [B2]
    assert db.match_builds("26100") == ["10.0.26100.1-wow64", B3]
    assert db.match_builds("26100", "x64") == [B3]
    assert db.match_builds("26100.1") == ["10.0.26100.1-wow64", B3]
    assert db.match_builds("10.0.26100.1") == ["10.0.26100.1-wow64", B3]
    assert db.match_builds("10.0") == db.builds()
    assert db.match_builds("") == db.builds() and db.match_builds(None) == db.builds()
    assert db.match_builds("7601") == [] and db.match_builds("10.0.2") == []
    assert db.match_builds(B2, "wow64") == []


def test_resolve_agreement_and_filters():
    db = db3()
    r = db.resolve(0x18)
    assert r.names == ("NtAllocateVirtualMemory",) and r.considered == 3 and r.agreement == 1.0
    r = db.resolve(0x50)
    assert r.names == ("NtProtectVirtualMemory", "NtCreateThing")
    assert r.support["NtCreateThing"] == (B3,) and r.agreement == pytest.approx(2 / 3)
    assert db.resolve(0x50, builds=[B3, "missing"]).names == ("NtCreateThing",)
    assert db.resolve(0x1EA).names == () and db.resolve(0x1EA).agreement == 0.0
    assert db.resolve(0x1EA, arch="wow64").names == ("NtWow64AllocateVirtualMemory64",)
    tie = db.resolve(0x1000, builds=[B1, B3])
    assert tie.names == ("NtUserA", "NtUserGetMessage") and tie.agreement == 0.5


def test_lookup_and_reverse_lookup():
    db = db3()
    assert db.lookup(0x50) == ["NtProtectVirtualMemory", "NtCreateThing"]
    assert db.lookup(0x50, build="26100") == ["NtCreateThing"]
    assert db.lookup(0x50, build="nope") == []
    assert db.ssns_for("ZwAllocateVirtualMemory") == {B1: 0x18, B2: 0x18, B3: 0x18}
    assert db.ssns_for("NtUserA", build="22621") == {B2: 0x1000}
    assert db.ssns_for("NtWow64AllocateVirtualMemory64", arch="wow64") == {"10.0.26100.1-wow64": 0x1EA}
    assert db.ssns_for("NtMissing") == {}


def test_ambiguities_across_builds():
    db = db3()
    assert db.ambiguities() == {
        0x50: {"NtCreateThing": (B3,), "NtProtectVirtualMemory": (B1, B2)},
        0x1000: {"NtUserA": (B2, B3), "NtUserGetMessage": (B1,)},
    }
    assert db.ambiguities("wow64") == {}


def test_copy_is_independent_and_counts():
    db = db3()
    clone = db.copy()
    clone.add_table(B1, {7: "NtSeven"})
    assert 7 not in db[B1] and 7 in clone[B1]
    assert db.entry_count == 10 and clone.entry_count == 11


# --------------------------------------------------------------------------- serialization


def test_round_trips(tmp_path):
    db = db3()
    assert T.SsnDatabase.from_dict(db.to_dict()) == db
    assert T.SsnDatabase.from_json_bytes(db.to_json_bytes()) == db
    assert T.SsnDatabase.from_gzip_bytes(db.to_gzip_bytes()) == db
    assert T.SsnDatabase.from_bytes(db.to_gzip_bytes()) == db
    assert T.SsnDatabase.from_bytes(bytearray(db.to_json_bytes())) == db
    assert db.to_gzip_bytes() == db3().to_gzip_bytes()  # deterministic output
    for name in ("db.json", "db.json.gz"):
        db.save(tmp_path / name)
        loaded = T.SsnDatabase.load(tmp_path / name)
        assert loaded == db and loaded.info("10.0.26100.1-wow64").arch == "wow64"
        assert loaded.info(B1).source == "ntdll.dll"
    assert (tmp_path / "db.json.gz").read_bytes()[:2] == b"\x1f\x8b"
    assert json.loads((tmp_path / "db.json").read_bytes())["format"] == T.FORMAT_NAME


def _doc(**builds):
    return {"format": T.FORMAT_NAME, "version": 1, "builds": builds}


@pytest.mark.parametrize("obj", [
    [],
    {"format": "other", "version": 1, "builds": {}},
    {"format": T.FORMAT_NAME, "version": 2, "builds": {}},
    {"format": T.FORMAT_NAME, "version": True, "builds": {}},
    {"format": T.FORMAT_NAME, "version": 1, "builds": []},
    _doc(b=[]),
    _doc(b={"arch": "x64", "ssns": []}),
    _doc(b={"arch": "x64", "ssns": {"01": "NtA"}}),
    _doc(b={"arch": "x64", "ssns": {"-1": "NtA"}}),
    _doc(b={"arch": "x64", "ssns": {"1.0": "NtA"}}),
    _doc(b={"arch": "x64", "ssns": {"65536": "NtA"}}),
    _doc(b={"arch": "x64", "ssns": {"١": "NtA"}}),
    _doc(b={"arch": "x64", "ssns": {"1": "Nt-A"}}),
    _doc(b={"arch": "x64", "ssns": {}}),
    _doc(b={"arch": None, "ssns": {"1": "NtA"}}),
    _doc(b={"arch": "x64", "source": 5, "ssns": {"1": "NtA"}}),
    _doc(**{"bad id": {"arch": "x64", "ssns": {"1": "NtA"}}}),
])
def test_from_dict_rejects_malformed(obj):
    with pytest.raises(ParseError):
        T.SsnDatabase.from_dict(obj)


def test_from_dict_build_cap(monkeypatch):
    monkeypatch.setattr(T, "MAX_BUILDS", 1)
    with pytest.raises(ParseError):
        T.SsnDatabase.from_dict(_doc(a={"arch": "x64", "ssns": {"1": "NtA"}}, b={"arch": "x64", "ssns": {"1": "NtA"}}))


@pytest.mark.parametrize("blob", [b"\xff\xfe", b"{", b"[" * 100000 + b"]" * 100000, b"null", b""])
def test_from_json_bytes_rejects_malformed(blob):
    with pytest.raises(ParseError):
        T.SsnDatabase.from_json_bytes(blob)


def test_gzip_errors_and_caps(monkeypatch):
    good = db3().to_gzip_bytes()
    for blob in (b"\x1f\x8b", good[:10], good[:-6], good[:-1] + bytes([good[-1] ^ 0xFF]),
                 b"\x1f\x8b\x08\x00" + b"\x00" * 30):
        with pytest.raises(ParseError):
            T.SsnDatabase.from_bytes(blob)
    bomb = gzip.compress(b" " * 5000)
    monkeypatch.setattr(T, "MAX_DB_BYTES", 1000)
    with pytest.raises(ParseError, match="exceeds"):
        T.SsnDatabase.from_gzip_bytes(bomb)
    with pytest.raises(ParseError):
        T.SsnDatabase.from_gzip_bytes(b"\x1f\x8b" + b"\x00" * 2000)
    with pytest.raises(ParseError):
        T.SsnDatabase.from_json_bytes(b" " * 2000)


def test_load_size_cap(tmp_path, monkeypatch):
    path = tmp_path / "big.json"
    path.write_bytes(b" " * 100)
    monkeypatch.setattr(T, "MAX_DB_BYTES", 10)
    with pytest.raises(ParseError, match="larger"):
        T.SsnDatabase.load(path)


# --------------------------------------------------------------------------- merge_tables


def test_merge_tables_sources():
    a = T.SsnDatabase({B1: {1: "NtA"}}, source="ntdll.dll")
    plain = {B2: {1: "NtA"}, B1: {2: "NtB"}}
    merged = T.merge_tables([a, plain])
    assert merged.builds() == [B1, B2] and dict(merged[B1]) == {1: "NtA", 2: "NtB"}
    assert T.merge_tables(a) == a and T.merge_tables(plain) == T.SsnDatabase(plain)
    assert merged.info(B2).arch == "x64"
    with pytest.raises(TypeError):
        T.merge_tables([a, 5])


def test_merge_tables_conflicts_and_ambiguities():
    first = T.SsnDatabase({B1: {1: "NtA"}})
    second = T.SsnDatabase({B1: {1: "NtB"}, B2: {1: "NtC"}})
    with pytest.raises(ValueError):
        T.merge_tables([first, second])
    merged = T.merge_tables([first, second], on_conflict="override")
    assert merged[B1][1] == "NtB"
    assert merged.ambiguities() == {1: {"NtB": (B1,), "NtC": (B2,)}}


# --------------------------------------------------------------------------- bundled database (known answers)

BUNDLED_VERSIONS = ("10.0.26100.9549", "10.0.26100.9711", "10.0.26100.9818", "10.0.26100.9974")


def test_bundled_database_contents():
    db = T.load_default_database()
    assert db.builds("x64") == [f"{v}-x64" for v in BUNDLED_VERSIONS]
    assert db.builds("wow64") == [f"{v}-wow64" for v in BUNDLED_VERSIONS]
    assert db.builds("x86") == []
    for build in db.builds("x64"):
        table = db[build]
        # Known answers taken from the ntdll.dll / win32u.dll files listed in data/PROVENANCE.md.
        assert table[0x18] == "NtAllocateVirtualMemory"
        assert table[0x0F] == "NtClose"
        assert table[0x50] == "NtProtectVirtualMemory"
        assert table[0x5A] == "NtQuerySystemTime"  # filled from the sorted Zw* order (jmp stub in user mode)
        assert table[0x1004] == "NtUserGetMessage"
        assert db.info(build).source == "ntdll.dll+win32u.dll"
        assert len([s for s in table if s < 0x1000]) == 490
    assert db.ssns_for("NtWow64ReadVirtualMemory64", arch="wow64")
    assert db.ssns_for("NtWow64ReadVirtualMemory64", arch="x64") == {}


def test_bundled_database_records_win32k_renumbering():
    db = T.load_default_database()
    ambiguous = db.ambiguities("x64")
    assert len(ambiguous) == 1151 and min(ambiguous) == 0x115B  # ntdll numbers are identical in all four builds
    assert len(db.ambiguities("wow64")) == 1149
    assert db.ssns_for("NtDxgkGetContextQos") == {"10.0.26100.9818-x64": 0x115B, "10.0.26100.9974-x64": 0x115B}
    old = db.lookup(0x115B, build="26100.9549")
    new = db.lookup(0x115B, build="26100.9818")
    assert old == ["NtDxgkGetNativeFenceLogDetail"] and new == ["NtDxgkGetContextQos"]


def test_bundled_database_copies_are_independent():
    first = T.load_default_database()
    first.add_table("custom-1", {1: "NtA"})
    assert "custom-1" not in T.load_default_database()
