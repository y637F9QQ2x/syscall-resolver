"""Tests for the bounds-checked reader and low-level decoding helpers."""

import pytest

from syscall_resolver.core import stubs as S
from syscall_resolver.core.errors import ParseError
from syscall_resolver.core.reader import ByteReader, as_bytes


def test_as_bytes():
    assert as_bytes(b"ab", limit=2) == b"ab"
    assert as_bytes(bytearray(b"ab"), limit=2) == b"ab" and as_bytes(memoryview(b"ab"), limit=2) == b"ab"
    with pytest.raises(ParseError, match="hard cap"):
        as_bytes(b"abc", limit=2, what="blob")
    with pytest.raises(TypeError, match="blob must be bytes-like"):
        as_bytes(["a"], limit=2, what="blob")


def test_reader_bounds():
    r = ByteReader(bytes(range(16)))
    assert (r.u16(0), r.u32(0), r.u64(8)) == (0x0100, 0x03020100, 0x0F0E0D0C0B0A0908)
    assert r.bytes_at(14, 2) == b"\x0e\x0f"
    for call in (lambda: r.u16(15), lambda: r.u32(-1), lambda: r.u64(9), lambda: r.bytes_at(0, 17),
                 lambda: r.require(0, -1)):
        with pytest.raises(ParseError):
            call()


def test_reader_cstring():
    r = ByteReader(b"abc\x00defg")
    assert r.cstring(0, 8, 16) == b"abc"
    assert r.cstring(3, 8, 16) == b""
    with pytest.raises(ParseError, match="unterminated"):
        r.cstring(4, 8, 16)
    with pytest.raises(ParseError, match="unterminated"):
        r.cstring(0, 8, 2)
    with pytest.raises(ParseError, match="outside"):
        r.cstring(8, 8, 16)
    with pytest.raises(ParseError, match="outside"):
        r.cstring(-1, 8, 16)
    with pytest.raises(ParseError, match="outside"):
        r.cstring(2, 2, 16)


@pytest.mark.parametrize("code, expected", [
    ("c0", (1, 3, 0, 0, None)),
    ("05 78 56 34 12", (5, 0, 0, 5, 0x12345678)),
    ("44 24 f8", (3, 1, 0, 4, -8)),
    ("04 25 00 10 00 00", (6, 0, 0, 4, 0x1000)),
    ("84 24 00 01 00 00", (6, 2, 0, 4, 0x100)),
    ("80 00 00 00 80", (5, 2, 0, 0, -0x80000000)),
    ("04 08", (2, 0, 0, 4, None)),
])
def test_modrm_decoding(code, expected):
    assert S._modrm(bytes.fromhex(code), 0) == expected


@pytest.mark.parametrize("code", ["", "04", "04 25 00", "05 00 00", "44 24", "40", "80 00 00"])
def test_modrm_truncation(code):
    assert S._modrm(bytes.fromhex(code), 0) is None


def test_helpers_reject_out_of_range_positions():
    assert S._modrm(b"\xc0", -1) is None
    assert S._hook_at(b"", 5) is None and S._hook_at(b"\xe9", -1) is None
    assert S._decode_dynamic_load(b"", 0) == 0 and S._decode_dynamic_load(b"\x8b", -1) == 0
    assert S._decode_dynamic_load(b"\x41\x8b", 0) == 0  # truncated ModRM
    assert S._x64_transfer(b"\x90", 5, 0) is None
    assert S._imm32_operand_start(b"\x4c\x8b\xd1\xb8", 0) is None
    assert S._dominant_stride([]) is None


def test_extraction_evidence_requires_the_right_displacements():
    head = bytes.fromhex("3d 4c 8b d1 b8 75 08")
    for code in ("66 8b 48 08", "80 78 06 01", "80 78 08 00", "0f b7 48 05", "8a 48 06", "80 78"):
        assert [s for s in S.detect_stubs(head + bytes.fromhex(code) + b"\xc3") if s.kind == "hells_gate"] == [], code
