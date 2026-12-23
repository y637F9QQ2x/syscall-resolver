"""Seeded robustness tests: mutated and random inputs may only produce results or ParseError."""

import random

from syscall_resolver.core import pe_exports as P
from syscall_resolver.core import scanner as SC
from syscall_resolver.core import ssn_table as T
from syscall_resolver.core import stubs as S
from syscall_resolver.core import syscall_dll as D
from syscall_resolver.core.errors import ParseError
from synth import (BYTE_COMPARE_RESOLVER, ORDINARY_CODE_NOT_A_STUB, Export, build_pe, lab_database, mutate,
                   ntdll_x64, u32, wow64_fs_stub, wow64_stub, x64_stub_win7, x64_stub_win10, x86_int2e_stub,
                   x86_native_stub)

ITERATIONS = 2500
RESOLVER = bytes.fromhex("81 38 4c 8b d1 b8 75 10 48 83 c0 20 80 38 e9 0f b6 50 05 0f b6 40 04 c1 e2 08 0b c2 c3")


def x64_corpus():
    hooked = bytearray(b"".join(x64_stub_win10(0x20 + i) for i in range(8)))
    hooked[96:101] = b"\xe9" + u32(0x1000)
    hooked[128:142] = b"\xff\x25" + u32(0) + b"\x11" * 8
    hooked[200:205] = b"\xe9" + u32(0x2000)
    gadget = bytearray(bytes.fromhex("4c 8b d1 b8 18 00 00 00 e9") + u32(27) + b"\xcc" * 40)
    gadget[40:43] = b"\x0f\x05\xc3"
    return [
        bytes(hooked),
        bytes(gadget),
        b"".join(x64_stub_win7(i) for i in range(6)),
        RESOLVER + BYTE_COMPARE_RESOLVER,
        bytes.fromhex("4c 8b d1 8b 05 38 21 00 00 0f 05 c3 8b 05 10 00 00 00 4c 8b d1 0f 05 c3 4c 8b d1 0f 05 c3"),
        bytes.fromhex("4c 8b d1 b8 18 00 00 00 ff 25 02 00 00 00 cc cc") + b"\x00" * 8,
        bytes.fromhex("4c 8b d1 b8 18 00 00 00 49 bb") + b"\x11" * 8 + bytes.fromhex("41 ff e3 b8 18 00 00 00 49 89 ca 0f 05"),
        ORDINARY_CODE_NOT_A_STUB,
    ]


def x86_corpus():
    return [
        b"".join(wow64_stub(i, high=i % 3) for i in range(6)),
        x86_native_stub(0x10) + x86_int2e_stub(0x11) + x86_native_stub(0x12),
        wow64_fs_stub(0x2C, marker=0x3A, ret=0x10),
        bytes.fromhex("b8 18 00 00 00 ba 00 03 fe 7f ff 12 c2 08 00 b8 18 00 00 00 b9 00 00 00 00 8d 54 24 04"
                      "64 ff 15 c0 00 00 00 83 c4 04 c2 14 00"),
    ]


def check_stubs(stubs, data, arch):
    kinds = S.X64_KINDS if arch == "x64" else S.X86_KINDS
    previous_end = 0
    for stub in stubs:
        assert isinstance(stub, S.SyscallStub)
        assert 0 <= stub.offset < len(data) and stub.end <= len(data)
        assert stub.offset >= previous_end  # sorted, non-overlapping
        assert data[stub.offset:stub.end] == stub.instruction_bytes
        assert 0 < len(stub.instruction_bytes) <= S.MAX_STUB_SPAN
        assert stub.kind in kinds
        assert stub.ssn == S.SSN_UNKNOWN or 0 <= stub.ssn <= 0xFFFF
        assert 0.0 < stub.score <= 1.0
        previous_end = stub.end


def test_fuzz_stub_detector_x64():
    rng = random.Random(0x5EED0001)
    corpus = x64_corpus()
    for _ in range(ITERATIONS):
        data = mutate(rng, rng.choice(corpus))
        base = rng.choice((0, 0x140000000, rng.randrange(1 << 47)))
        try:
            check_stubs(S.detect_stubs(data, "x64", base=base), data, "x64")
        except ParseError:
            pass


def test_fuzz_stub_detector_x86():
    rng = random.Random(0x5EED0002)
    corpus = x86_corpus()
    for _ in range(ITERATIONS):
        data = mutate(rng, rng.choice(corpus))
        try:
            check_stubs(S.detect_stubs(data, "x86"), data, "x86")
        except ParseError:
            pass


ALPHABET = bytes.fromhex(
    "4c 8b d1 b8 00 0f 05 34 cd 2e e9 ff 25 41 e3 49 bb 48 ba d2 64 15 c0 80 3c 81 38 e8 89 ca 75 03 90 66"
    "1f 44 8d 54 24 04 5a 7a 20 83 c1 6b b6 b7 8a c3 3d 68 c7 b9 f6 fe 7f 01 12")


def test_fuzz_random_instruction_soup():
    rng = random.Random(0x5EED0003)
    for _ in range(ITERATIONS):
        n = rng.randrange(0, 400)
        data = bytes(rng.choice(ALPHABET) if rng.random() < 0.85 else rng.randrange(256) for _ in range(n))
        for arch in ("x64", "x86"):
            check_stubs(S.detect_stubs(data, arch), data, arch)
            stub = S.match_stub_at(data, rng.randrange(n + 1), arch)
            assert stub is None or isinstance(stub, S.SyscallStub)


def pe_corpus():
    plus = ntdll_x64([(0, "AccessCheck"), (1, "Close"), (2, "QuerySystemTime")], non_syscall_at=2)
    wow = build_pe([Export("NtA", code=wow64_stub(1, high=3)), Export("ZwA", alias_of="NtA"),
                    Export("NtB", code=wow64_stub(2)), Export("RtlFwd", forwarder="NTDLL.RtlB")],
                   machine=0x14C, file_version=(10, 0, 26100, 1), unnamed=2)
    mapped = build_pe([Export("NtA", code=x64_stub_win10(5)), Export("ZwA", alias_of="NtA")], mapped=True,
                      file_version=(10, 0, 1, 2))
    corpus = []
    for pe, is_mapped in ((plus, False), (wow, False), (mapped, True)):
        image = P.parse_pe_image(pe.data, mapped=is_mapped)
        fields = list(pe.field_offsets.values())
        directory = image.rva_to_offset(pe.export_dir_rva)
        fields += list(range(directory, min(len(pe.data), directory + pe.export_dir_size), 2))
        corpus.append((pe.data, fields, is_mapped))
    return corpus


def pe_rva(directory):
    return directory.exports[0].rva if directory.exports else 0


def test_fuzz_pe_parser_and_dll_analysis():
    rng = random.Random(0x5EED0004)
    corpus = pe_corpus()
    for _ in range(ITERATIONS + 500):
        data, fields, is_mapped = rng.choice(corpus)
        mutated = mutate(rng, data, field_offsets=fields)
        try:
            image = P.parse_pe_image(mutated, mapped=is_mapped)
            directory = P.parse_export_directory(mutated, image=image)
            for export in directory.exports:
                assert isinstance(export.name, str) and export.name
                assert 0 <= export.rva <= 0xFFFFFFFF and export.ordinal >= 0
            for rva in (rng.randrange(1 << 32), rng.randrange(0x4000), pe_rva(directory)):
                span = image.rva_span(rva)
                if span is not None:
                    assert 0 <= span[0] and span[1] > 0 and span[0] + span[1] <= len(mutated)
        except ParseError:
            pass
        try:
            version = P.find_file_version(mutated)
            assert version is None or version.count(".") == 3
        except ParseError:
            pass
        try:
            table = D.analyze_syscall_dll(mutated, mapped=is_mapped)
            assert all(0 <= ssn <= 0xFFFF for ssn in table.ssns)
        except ParseError:
            continue
        D.tables_to_database([table])  # every analysis result is accepted by the database (never raises)


def test_fuzz_ssn_database_loader():
    rng = random.Random(0x5EED0005)
    db = T.SsnDatabase()
    db.add_table("10.0.26100.1-x64", {i: f"NtName{i}" for i in range(0, 40, 3)}, source="ntdll.dll")
    db.add_table("10.0.26100.1-wow64", {1: "NtWow64A", 0x1000: "NtUserB"}, arch="wow64")
    blobs = [db.to_gzip_bytes(), db.to_json_bytes()]
    for _ in range(ITERATIONS):
        blob = mutate(rng, rng.choice(blobs))
        try:
            parsed = T.SsnDatabase.from_bytes(blob)
        except ParseError:
            continue
        for build in parsed:
            assert parsed[build] and parsed.info(build).arch in T.TABLE_ARCHES


def test_fuzz_scan_and_resolve():
    rng = random.Random(0x5EED0006)
    db = lab_database()
    db.add_table("10.0.65000.2-wow64", {1: "NtWow64A", 0x18: "NtAllocateVirtualMemory"}, arch="wow64")
    corpus = [(d, "x64") for d in x64_corpus()] + [(d, "x86") for d in x86_corpus()]
    for _ in range(2000):
        data, arch = rng.choice(corpus)
        data = mutate(rng, data)
        base = rng.choice((0, 0x10000000, 0x140000000))
        try:
            results = SC.scan_syscalls(data, arch, db, rng.choice((None, "", "65000", "65000.2")), base=base,
                                       min_confidence=rng.random() * 0.5)
        except ParseError:
            continue
        for r in results:
            assert 0.0 <= r.confidence <= 1.0 and r.address == base + r.offset
            assert all(isinstance(name, str) for name in r.names)


def new_shapes_corpus():
    """Shapes recognised since 1.0.5: jumper, mov rax imm32, argument moves, jmp rel8/[reg], sorted-Zw resolvers."""
    home = bytes.fromhex("48 8b 4c 24 08 48 8b 54 24 10 4c 8b 44 24 18 4c 8b 4c 24 20")
    reads = bytes.fromhex("48 63 41 3c 8b 84 08 88 00 00 00")
    return [
        home + bytes.fromhex("4c 8b d1 41 ff e3") + home + bytes.fromhex("4c 8b d1 ff e0"),
        bytes.fromhex("4c 8b d1 48 c7 c0 18 00 00 00 0f 05 c3 48 c7 c0 19 00 00 00 49 89 ca 0f 05 c3"),
        bytes.fromhex("b8 18 00 00 00 4c 8b d1 48 89 54 24 10 4c 8b 44 24 28 48 89 d6 0f 05 c3"),
        bytes.fromhex("4c 8b d1 b8 18 00 00 00 eb 02 cc cc 0f 05 c3 4c 8b d1 b8 19 00 00 00 41 ff 63 08"),
        reads + bytes.fromhex("90 0f b7 02 66 81 3a 5a 77 75 10 3d 5a 77 00 00 66 3d 5a 77 c3"),
        reads + b"\x90" * 40 + bytes.fromhex("66 41 81 7c 24 08 5a 77 0f 05 cd 2e"),
    ]


def test_fuzz_new_stub_shapes_x64():
    rng = random.Random(0x5EED0007)
    corpus = new_shapes_corpus()
    for _ in range(ITERATIONS):
        data = mutate(rng, rng.choice(corpus))
        try:
            stubs = S.detect_stubs(data, "x64", base=rng.choice((0, 0x140000000)))
        except ParseError:
            continue
        check_stubs(stubs, data, "x64")
        sites, capped = S.find_transfer_sites(data, "x64", stubs=stubs, limit=rng.choice((0, 1, 4, 100)))
        assert sites == sorted(set(sites)) and all(data[p:p + 2] in (b"\x0f\x05", b"\xcd\x2e") for p in sites)
        # resolver findings (hells_gate) hold no transfer instruction, so they explain no site
        assert not any(s.offset <= p < s.offset + S.MAX_STUB_SPAN for s in stubs if s.kind != "hells_gate"
                       for p in sites)
        assert isinstance(capped, bool)


NEW_ALPHABET = bytes.fromhex(
    "4c 8b d1 b8 00 0f 05 cd 2e 48 c7 c0 18 eb 02 c3 ff 23 63 41 3c 84 08 88 66 81 3a 5a 77 3d 89 54 24 10 f2 e0"
    "e3 34 0c 04 4a 4d c2 90")


def test_fuzz_random_soup_with_new_shapes():
    rng = random.Random(0x5EED0008)
    for _ in range(ITERATIONS):
        n = rng.randrange(0, 300)
        data = bytes(rng.choice(NEW_ALPHABET) if rng.random() < 0.9 else rng.randrange(256) for _ in range(n))
        for arch in ("x64", "x86"):
            stubs = S.detect_stubs(data, arch)
            check_stubs(stubs, data, arch)
            sites, _capped = S.find_transfer_sites(data, arch, stubs=stubs)
            assert all(0 <= p < len(data) - 1 for p in sites)
            stub = S.match_stub_at(data, rng.randrange(n + 1), arch)
            assert stub is None or isinstance(stub, S.SyscallStub)
