"""Tests for core.report: comment lines, Markdown and plain-text rendering."""

from syscall_resolver.core import report as R
from syscall_resolver.core.scanner import ResolvedSyscall
from syscall_resolver.core.ssn_table import SsnDatabase


def result(**kwargs):
    base = dict(offset=0, ssn=0x18, names=["NtAllocateVirtualMemory"], kind="direct", confidence=0.95,
                address=0x140001000, detail="syscall")
    base.update(kwargs)
    return ResolvedSyscall(**base)


def test_format_comment_variants():
    assert R.format_comment(result()) == \
        "[syscall-resolver] NtAllocateVirtualMemory (SSN 0x18, direct, confidence 0.95)"
    assert R.format_comment(result(names=["NtA", "NtB"], confidence=0.475)) == \
        "[syscall-resolver] NtA (or NtB) (SSN 0x18, direct, confidence 0.47)"
    assert R.format_comment(result(names=["NtA", "NtB", "NtC", "NtD"])).startswith(
        "[syscall-resolver] NtA (or NtB, NtC, ...)")
    assert R.format_comment(result(names=[], confidence=0.475)) == \
        "[syscall-resolver] unresolved syscall (SSN 0x18, direct, confidence 0.47)"
    assert R.format_comment(result(ssn=-1, names=[], kind="dynamic", confidence=0.7)) == \
        "[syscall-resolver] syscall with a run-time SSN (dynamic, confidence 0.70)"
    assert R.format_comment(result(ssn=-1, names=[], kind="hells_gate", confidence=0.85)) == \
        "[syscall-resolver] Hell's Gate-style SSN resolver (hells_gate, confidence 0.85)"


def test_merge_comment_keeps_user_text():
    line = "[syscall-resolver] NtClose (SSN 0xf, direct, confidence 0.95)"
    assert R.merge_comment(None, line) == line
    assert R.merge_comment("", line) == line
    assert R.merge_comment("my note", line) == "my note\n" + line
    old = "my note\n[syscall-resolver] NtOld (SSN 0xf, direct, confidence 0.50)\nsecond note\n\n"
    assert R.merge_comment(old, line) == "my note\nsecond note\n" + line
    assert R.merge_comment(R.merge_comment("x", line), line) == "x\n" + line


def test_results_markdown_and_plaintext():
    rows = [result(), result(address=0x140002000, kind="hells_gate", ssn=-1, names=[], confidence=0.75,
                             detail="a | b")]
    md = R.results_markdown(rows, title="Scan", context=["Architecture: x64"])
    assert md.startswith("# Scan\n\n- Architecture: x64\n- 2 findings (direct 1, hells_gate 1); 1 with a resolved name")
    assert "| 0x140001000 | direct | 0x18 | NtAllocateVirtualMemory | 0.95 | syscall |" in md
    assert "| 0x140002000 | hells_gate | - | - | 0.75 | a \\| b |" in md
    text = R.results_plaintext(rows, title="Scan", context=["ctx"])
    assert text.splitlines()[:4] == ["Scan", "====", "ctx", "2 findings (direct 1, hells_gate 1); 1 with a resolved name"]
    assert "0x140001000  direct  0x18  NtAllocateVirtualMemory  0.95  (syscall)" in text
    empty = R.results_markdown([], title="Nothing")
    assert "0 findings (none)" in empty and "|" not in empty


def test_untrusted_names_cannot_inject_markdown():
    md = R.results_markdown([result()], title="Scan: [x](http://e) <b>", context=["function [y](http://e) `z` *w*"])
    assert "[x](" not in md and "<b" not in md and "[y](" not in md
    assert md.startswith("# Scan: \\[x\\](http://e) &lt;b&gt;\n")
    assert "- function \\[y\\](http://e) \\`z\\` \\*w\\*" in md
    assert "| 0x140001000 | direct | 0x18 | NtAllocateVirtualMemory | 0.95 | syscall |" in md  # rows unchanged
    db = SsnDatabase()
    db.add_table("b1-x64", {1: "NtA"}, source="[s](http://e) <img src=x>")
    text = R.database_markdown(db)
    assert "[s](" not in text and "<img" not in text
    assert "| b1-x64 | x64 | 1 | \\[s\\](http://e) &lt;img src=x&gt; |" in text
    # '&' is encoded too, so text that already looks like a character reference is shown as written.
    assert R.results_markdown([], title="a&b &lt;c> \\<d").startswith("# a&amp;b &amp;lt;c&gt; \\\\&lt;d\n")


def test_report_row_cap(monkeypatch):
    monkeypatch.setattr(R, "MAX_REPORT_ROWS", 1)
    rows = [result(), result(address=1)]
    assert "Only the first 1 of 2 findings are listed." in R.results_markdown(rows)
    assert "Only the first 1 of 2 findings are listed." in R.results_plaintext(rows)


def test_database_markdown():
    db = SsnDatabase()
    db.add_table("b1-x64", {1: "NtA", 2: "NtB"}, source="ntdll.dll")
    db.add_table("b2-x64", {1: "NtC", 2: "NtD"})
    db.add_table("b1-wow64", {1: "NtA"}, arch="wow64")
    text = R.database_markdown(db, max_ambiguities=1)
    assert "3 builds, 5 entries." in text
    assert "| b1-x64 | x64 | 2 | ntdll.dll |" in text and "| b2-x64 | x64 | 2 | - |" in text
    assert "## Ambiguous SSNs (x64 numbering): 2" in text
    assert "| 0x1 | NtA (b1-x64); NtC (b2-x64) |" in text
    assert "Only the first 1 ambiguous SSNs are listed." in text
    assert "wow64 numbering" not in text
    assert R.database_markdown(SsnDatabase()) == "# SSN database\n\n0 builds, 0 entries.\n\n"
    db.add_table("b2-wow64", {1: "NtOther"}, arch="wow64")
    both = R.database_markdown(db)
    assert "## Ambiguous SSNs (x64 numbering): 2" in both and "## Ambiguous SSNs (wow64 numbering): 1" in both
    assert "Only the first" not in both
