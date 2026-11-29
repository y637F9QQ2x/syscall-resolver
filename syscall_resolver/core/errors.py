"""Exception types shared by the core modules."""

from __future__ import annotations

__all__ = ["ParseError"]


class ParseError(ValueError):
    """Input bytes or serialized data are malformed, truncated or exceed a hard cap.

    Every parser in :mod:`core` raises only this exception for bad input; it
    never lets ``IndexError``, ``struct.error``, ``UnicodeDecodeError`` or
    similar low-level errors escape.
    """
