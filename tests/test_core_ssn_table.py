"""Tests for core.ssn_table: building, merging, lookups and serialization (no table is bundled)."""

import gzip
import json
import os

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


def test_merged_source_is_shortened_at_entry_boundaries_with_a_count():
    # Regression: the merged source list was cut at 512 characters, mid-name and without notice.
    db = T.SsnDatabase()
    names = [f"dll{i:03d}-" + "x" * 40 + ".dll" for i in range(30)]  # 51 characters each
    db.add_table(B1, {1: "NtA"}, source=names[0])
    for name in names[1:]:
        db.add_table(B1, {1: "NtA"}, source=name)
    source = db.info(B1).source
    assert len(source) <= 512
    *kept, marker = source.split("+")
    assert kept == names[:len(kept)] and marker == f"...(at least {30 - len(kept)} more)"
    db.add_table(B1, {1: "NtA"}, source="late.dll")  # the count carries over; nothing is lost silently
    *kept2, marker2 = db.info(B1).source.split("+")
    assert kept2[:len(kept)] == kept and kept2[len(kept):] in ([], ["late.dll"])
    assert marker2 == f"...(at least {31 - len(kept2)} more)" and len(db.info(B1).source) <= 512
    assert T.SsnDatabase.from_bytes(db.to_json_bytes()).info(B1).source == db.info(B1).source
    small = T.SsnDatabase()
    small.add_table(B1, {1: "NtA"}, source="a.dll+b.dll")
    small.add_table(B1, {1: "NtA"}, source="b.dll+c.dll")
    assert small.info(B1).source == "a.dll+b.dll+c.dll"


def test_is_valid_name():
    assert T.is_valid_name("NtClose") and T.is_valid_name("_x" + "a" * 254)
    for bad in ("", "NtFoo@8", "Nt\ufffdX", "N" * 257, "1Nt", None, 7):
        assert not T.is_valid_name(bad), bad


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


def test_round_trips():
    # Writing and reading files is the adapter's job (core does no file I/O): see test_adapter's
    # test_database_files_round_trip_through_the_file_helpers.
    db = db3()
    assert T.SsnDatabase.from_dict(db.to_dict()) == db
    assert T.SsnDatabase.from_json_bytes(db.to_json_bytes()) == db
    assert T.SsnDatabase.from_gzip_bytes(db.to_gzip_bytes()) == db
    assert T.SsnDatabase.from_bytes(db.to_gzip_bytes()) == db
    assert T.SsnDatabase.from_bytes(bytearray(db.to_json_bytes())) == db
    assert db.to_gzip_bytes() == db3().to_gzip_bytes()  # deterministic output
    assert db.to_gzip_bytes()[:2] == b"\x1f\x8b"
    assert json.loads(db.to_json_bytes())["format"] == T.FORMAT_NAME
    for blob in (db.to_json_bytes(), db.to_gzip_bytes()):
        loaded = T.SsnDatabase.from_bytes(blob)
        assert loaded == db and loaded.info("10.0.26100.1-wow64").arch == "wow64"
        assert loaded.info(B1).source == "ntdll.dll"
    assert not hasattr(T.SsnDatabase, "save") and not hasattr(T.SsnDatabase, "load")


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


def test_gzip_members_padding_and_trailing_data():
    db = db3()
    text = db.to_json_bytes()
    split = gzip.compress(text[:100], mtime=0) + gzip.compress(text[100:], mtime=0)
    assert T.SsnDatabase.from_bytes(split) == db  # gzip(1) also concatenates members
    assert T.SsnDatabase.from_bytes(db.to_gzip_bytes() + b"\x00" * 32) == db  # zero padding is ignored
    for trailing in (b"garbage", b"\x00\x00\x01", b"\x1f"):
        with pytest.raises(ParseError, match="invalid gzip data"):
            T.SsnDatabase.from_bytes(db.to_gzip_bytes() + trailing)
    with pytest.raises(ParseError, match="not a gzip stream"):
        T._gunzip_capped(b"plain", 100)


def test_gzip_member_count_is_capped():
    import time

    empty = gzip.compress(b"", mtime=0)
    with pytest.raises(ParseError):  # 64 empty members are accepted as gzip but are no JSON document
        T.SsnDatabase.from_bytes(empty * T.MAX_GZIP_MEMBERS)
    assert T._gunzip_capped(empty * T.MAX_GZIP_MEMBERS, 10) == b""
    started = time.perf_counter()
    with pytest.raises(ParseError, match="gzip members"):
        T.SsnDatabase.from_bytes(empty * (T.MAX_GZIP_MEMBERS + 1))
    with pytest.raises(ParseError, match="gzip members"):
        T.SsnDatabase.from_bytes(empty * 50_000)  # about 1 MiB: rejected after 65 members, not after all
    if os.environ.get("SYSCALL_RESOLVER_PERF"):
        assert time.perf_counter() - started < 30


def test_json_container_density_is_capped():
    import time

    bomb = gzip.compress(b"[" + b"{}," * 3_000_000 + b"{}]")  # a few KiB that would build 3M objects
    assert len(bomb) < 64 * 1024
    started = time.perf_counter()
    with pytest.raises(ParseError, match="objects/arrays"):
        T.SsnDatabase.from_bytes(bomb)
    if os.environ.get("SYSCALL_RESOLVER_PERF"):
        assert time.perf_counter() - started < 30
    assert T.MAX_JSON_CONTAINERS == 2 * T.MAX_BUILDS + 2 + T.MAX_BUILDS * 512
    # Raw braces can only come from 'source' strings: the largest ones still load.
    braces = T.SsnDatabase()
    for i in range(4):
        braces.add_table(f"10.0.{i}.1-x64", {i: "NtA"}, source="{" * 512)
    for blob in (braces.to_json_bytes(), braces.to_gzip_bytes()):
        assert T.SsnDatabase.from_bytes(blob) == braces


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


# --------------------------------------------------------------------------- no bundled database


def test_no_ssn_table_is_bundled():
    # SSN tables come only from DLLs or database files the user provides; the function that once loaded
    # a bundled table stays for callers of the earlier core API and returns a new, empty database.
    first = T.load_default_database()
    assert first == T.SsnDatabase() and len(first) == 0 and first.entry_count == 0
    first.add_table("custom-1", {1: "NtA"})
    assert "custom-1" not in T.load_default_database()
    assert not hasattr(T, "DEFAULT_DATABASE_PATH") and not hasattr(T, "_DEFAULT_CACHE")


def test_without_returns_a_copy_without_one_build():
    from syscall_resolver.core.ssn_table import SsnDatabase as Db

    db = Db()
    db.add_table("10.0.1.1-x64", {1: "NtA"}, source="ntdll.dll")
    db.add_table("10.0.1.1-wow64", {2: "NtB"}, arch="wow64")
    smaller = db.without("10.0.1.1-x64")
    assert smaller.builds() == ["10.0.1.1-wow64"] and smaller.info("10.0.1.1-wow64").arch == "wow64"
    assert db.builds() == ["10.0.1.1-wow64", "10.0.1.1-x64"]  # the original is unchanged
    smaller.add_table("10.0.1.1-x64", {3: "NtC"})
    assert dict(db["10.0.1.1-x64"]) == {1: "NtA"}
    with pytest.raises(KeyError):
        db.without("missing")
    assert len(db.without("10.0.1.1-x64").without("10.0.1.1-wow64")) == 0
