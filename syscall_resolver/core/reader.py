"""Bounds-checked little-endian reads over an immutable byte buffer."""

from __future__ import annotations

from typing import Union

from .errors import ParseError

__all__ = ["BytesLike", "ByteReader", "as_bytes"]

BytesLike = Union[bytes, bytearray, memoryview]


def as_bytes(data: BytesLike, *, limit: int, what: str = "input") -> bytes:
    """Return ``data`` as ``bytes``; raise :class:`ParseError` above ``limit`` bytes.

    ``TypeError`` is raised for objects that are not bytes-like: that is a
    programming error, not malformed input.
    """
    if isinstance(data, bytes):
        buf = data
    elif isinstance(data, (bytearray, memoryview)):
        buf = bytes(data)
    else:
        raise TypeError(f"{what} must be bytes-like, not {type(data).__name__}")
    if len(buf) > limit:
        raise ParseError(f"{what} is {len(buf):#x} bytes; the hard cap is {limit:#x}")
    return buf


class ByteReader:
    """Random-access reader whose every access is checked against the buffer end."""

    __slots__ = ("data", "size")

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.size = len(data)

    def require(self, offset: int, length: int, what: str = "field") -> None:
        if offset < 0 or length < 0 or offset > self.size - length:
            raise ParseError(f"{what} at {offset:#x} (+{length:#x}) is outside the {self.size:#x}-byte input")

    def u16(self, offset: int, what: str = "u16") -> int:
        self.require(offset, 2, what)
        return int.from_bytes(self.data[offset:offset + 2], "little")

    def u32(self, offset: int, what: str = "u32") -> int:
        self.require(offset, 4, what)
        return int.from_bytes(self.data[offset:offset + 4], "little")

    def u64(self, offset: int, what: str = "u64") -> int:
        self.require(offset, 8, what)
        return int.from_bytes(self.data[offset:offset + 8], "little")

    def bytes_at(self, offset: int, length: int, what: str = "bytes") -> bytes:
        self.require(offset, length, what)
        return self.data[offset:offset + length]

    def cstring(self, offset: int, limit: int, max_len: int, what: str = "string") -> bytes:
        """Read a NUL-terminated string that must end before ``limit`` (exclusive).

        At most ``max_len`` bytes (excluding the terminator) are accepted.
        """
        end = min(limit, self.size)
        if offset < 0 or offset >= end:
            raise ParseError(f"{what} at {offset:#x} is outside the readable range")
        stop = min(end, offset + max_len + 1)
        nul = self.data.find(b"\x00", offset, stop)
        if nul < 0:
            raise ParseError(f"{what} at {offset:#x} is unterminated or longer than {max_len} bytes")
        return self.data[offset:nul]
