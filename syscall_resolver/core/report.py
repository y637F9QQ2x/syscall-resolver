"""Text rendering of scan results and database summaries (comments, Markdown, plain text)."""

from __future__ import annotations

import re
from collections import Counter
from typing import Callable, Iterable, List, Optional, Sequence

from .scanner import ResolvedSyscall
from .ssn_table import TABLE_ARCHES, SsnDatabase
from .stubs import KIND_HELLS_GATE

__all__ = [
    "COMMENT_PREFIX",
    "MAX_REPORT_ROWS",
    "database_markdown",
    "format_comment",
    "merge_comment",
    "remove_resolver_lines",
    "results_markdown",
    "results_plaintext",
]

COMMENT_PREFIX = "[syscall-resolver]"
MAX_REPORT_ROWS = 5000


def _describe(result: ResolvedSyscall) -> str:
    if result.kind == KIND_HELLS_GATE:
        if result.detail.startswith("sorted-Zw"):
            return "sorted-Zw SSN resolver"
        return "Hell's Gate-style SSN resolver"
    if not result.ssn_known:
        return "syscall with a run-time SSN"
    if not result.names:
        return "unresolved syscall"
    if len(result.names) == 1:
        return result.names[0]
    others = ", ".join(result.names[1:3]) + (", ..." if len(result.names) > 3 else "")
    return f"{result.names[0]} (or {others})"


def format_comment(result: ResolvedSyscall) -> str:
    """One-line annotation, e.g. ``[syscall-resolver] NtClose (SSN 0xf, direct, confidence 0.95)``."""
    ssn = f"SSN {result.ssn:#x}, " if result.ssn_known else ""
    return f"{COMMENT_PREFIX} {_describe(result)} ({ssn}{result.kind}, confidence {result.confidence:.2f})"


def _without_resolver_lines(existing: Optional[str]) -> List[str]:
    kept = [text for text in (existing or "").split("\n") if not text.startswith(COMMENT_PREFIX)]
    while kept and not kept[-1].strip():
        kept.pop()
    return kept


def merge_comment(existing: Optional[str], line: str) -> str:
    """Replace earlier resolver lines in ``existing`` with ``line``; other text is kept verbatim."""
    return "\n".join(_without_resolver_lines(existing) + [line])


def remove_resolver_lines(existing: Optional[str]) -> str:
    """``existing`` without its resolver lines (and the blank lines they leave at the end); other text is
    kept verbatim.  ``""`` when nothing else remains."""
    return "\n".join(_without_resolver_lines(existing))


def _cell(text: str) -> str:
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


_MARKDOWN_SYNTAX = re.compile(r"[`*_{}\[\]#+!<>&]")


def _escape_syntax(match: re.Match[str]) -> str:
    char = match.group(0)
    if char == "&":
        return "&amp;"
    if char == "<":
        return "&lt;"
    if char == ">":
        return "&gt;"
    return "\\" + char


def _untrusted(text: str) -> str:
    """:func:`_cell` plus escapes for Markdown syntax, for text that comes from the analysed file or the
    user (function and file names, database sources).

    ``&``, ``<`` and ``>`` become HTML character references, so the output never contains a raw ``<``
    and cannot form raw HTML or an autolink even in a renderer that ignores backslash escapes before
    ``<``. The other Markdown punctuation is backslash-escaped; with ``[``/``]`` escaped the text cannot
    form links or images. Parentheses are left alone: without an unescaped ``]`` before them they are
    plain text. One pass over the text, so no escape is itself escaped again.
    """
    return _MARKDOWN_SYNTAX.sub(_escape_syntax, _cell(text))


#: Width budgets (characters) of the lists a report cell joins; a database can give one SSN a
#: different name in each of thousands of builds, which would otherwise make every row megabytes long.
_NAMES_CELL = 512
_BUILDS_PER_NAME = 512
_AMBIGUITY_CELL = 4096


def _join_capped(items: Sequence[str], limit: int, separator: str = ", ",
                 render: Callable[[str], str] = str) -> str:
    """``separator.join(map(render, items))``, stopped before it passes ``limit`` characters with
    ``... (+N more)``.

    The first item is always kept.  Only the items up to the cut are rendered and joined, so the
    cost is bounded by ``limit`` and not by the length of ``items``.
    """
    kept: List[str] = []
    size = -len(separator)
    for item in map(render, items):
        size += len(separator) + len(item)
        if kept and size > limit:
            return f"{separator.join(kept)}{separator}... (+{len(items) - len(kept)} more)"
        kept.append(item)
    return separator.join(kept)


def _rows(results: Sequence[ResolvedSyscall]) -> List[List[str]]:
    rows = []
    for r in results[:MAX_REPORT_ROWS]:
        rows.append([
            f"{r.address:#x}",
            r.kind,
            f"{r.ssn:#x}" if r.ssn_known else "-",
            _join_capped(r.names, _NAMES_CELL) if r.names else "-",
            f"{r.confidence:.2f}",
            r.detail,
        ])
    return rows


def _summary(results: Sequence[ResolvedSyscall], truncated: bool = False) -> str:
    kinds = Counter(r.kind for r in results)
    resolved = sum(1 for r in results if r.names)
    parts = ", ".join(f"{kind} {count}" for kind, count in sorted(kinds.items()))
    count = f"at least {len(results)}" if truncated else str(len(results))
    return f"{count} findings ({parts or 'none'}); {resolved} with a resolved name"


def results_markdown(results: Sequence[ResolvedSyscall], *, title: str = "Syscall Resolver",
                     context: Iterable[str] = (), truncated: bool = False) -> str:
    """Markdown report; ``truncated`` (the scan stopped at a findings cap) prints the count as "at least N"."""
    lines = [f"# {_untrusted(title)}", ""]
    lines += [f"- {_untrusted(item)}" for item in context]
    lines += [f"- {_summary(results, truncated)}", ""]
    if results:
        lines.append("| Address | Kind | SSN | Name | Confidence | Detail |")
        lines.append("|---|---|---|---|---|---|")
        lines += ["| " + " | ".join(_cell(c) for c in row) + " |" for row in _rows(results)]
        if len(results) > MAX_REPORT_ROWS:
            lines += ["", f"Only the first {MAX_REPORT_ROWS} of {len(results)} findings are listed."]
    return "\n".join(lines) + "\n"


def results_plaintext(results: Sequence[ResolvedSyscall], *, title: str = "Syscall Resolver",
                      context: Iterable[str] = (), truncated: bool = False) -> str:
    """Plain-text report; ``truncated`` as in :func:`results_markdown`."""
    lines = [title, "=" * len(title)]
    lines += list(context)
    lines.append(_summary(results, truncated))
    for row in _rows(results):
        lines.append("  ".join(row[:5]) + (f"  ({row[5]})" if row[5] else ""))
    if len(results) > MAX_REPORT_ROWS:
        lines.append(f"Only the first {MAX_REPORT_ROWS} of {len(results)} findings are listed.")
    return "\n".join(lines) + "\n"


def database_markdown(db: SsnDatabase, *, max_ambiguities: int = 200) -> str:
    lines = ["# SSN database", "", f"{len(db)} builds, {db.entry_count} entries.", ""]
    if len(db):
        lines.append("| Build | Numbering | Entries | Source |")
        lines.append("|---|---|---|---|")
        for build_id in db:
            info = db.info(build_id)
            lines.append(f"| {_cell(build_id)} | {info.arch} | {len(db[build_id])} | {_untrusted(info.source or '-')} |")
    for arch in TABLE_ARCHES:
        ambiguous = db.ambiguities(arch)
        if not ambiguous:
            continue
        lines += ["", f"## Ambiguous SSNs ({arch} numbering): {len(ambiguous)}", "", "| SSN | Names (builds) |",
                  "|---|---|"]
        for ssn, names in list(ambiguous.items())[:max_ambiguities]:
            text = _join_capped(list(names), _AMBIGUITY_CELL, "; ",
                                lambda name, names=names: f"{name} ({_join_capped(names[name], _BUILDS_PER_NAME)})")
            lines.append(f"| {ssn:#x} | {_cell(text)} |")
        if len(ambiguous) > max_ambiguities:
            lines.append(f"\nOnly the first {max_ambiguities} ambiguous SSNs are listed.")
    return "\n".join(lines) + "\n"
