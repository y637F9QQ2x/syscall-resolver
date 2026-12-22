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


def _flooded_database(builds=300, ssns=3):
    db = SsnDatabase()
    for b in range(builds):
        db.add_table(f"10.0.{b:05d}.1-x64-padding-padding-padding",
                     {s: f"N{b:04d}_{s:02d}".ljust(250, "x") for s in range(ssns)})
    return db


def test_report_rows_cap_the_candidate_name_list():
    # Regression: each row joined every candidate name, so a database naming one SSN differently in
    # thousands of builds made results_markdown/results_plaintext gigabytes long.
    names = [f"N{b:04d}".ljust(250, "x") for b in range(4096)]
    results = [ResolvedSyscall(i * 16, 1, names, "direct", 0.1, address=0x1000 + i * 16) for i in range(50)]
    for render in (R.results_markdown, R.results_plaintext):
        text = render(results)
        assert len(text) < 50 * 1024, render.__name__
        assert names[0] in text and names[1] in text and names[2] not in text
        assert "... (+4094 more)" in text
    short = [ResolvedSyscall(0, 1, ["NtA", "NtB", "NtC"], "direct", 0.5)]
    assert "| NtA, NtB, NtC |" in R.results_markdown(short)  # short lists are unchanged
    assert R._join_capped(["a" * 600], 10) == "a" * 600  # the first item is always kept


def test_database_markdown_caps_build_and_name_lists():
    # Regression: every ambiguous row listed every build id of every name (tens of MB of Markdown).
    db = _flooded_database()
    text = R.database_markdown(db)
    rows = [line for line in text.splitlines() if line.startswith("| 0x")]
    assert len(rows) == 3
    assert all(len(row) < 5000 for row in rows)
    assert all("more)" in row for row in rows)
    assert len(text) < 120 * 1024
    small = SsnDatabase()
    small.add_table("b1-x64", {1: "NtOne"})
    small.add_table("b2-x64", {1: "NtTwo"})
    small.add_table("b3-x64", {1: "NtTwo"})
    assert "| 0x1 | NtOne (b1-x64); NtTwo (b2-x64, b3-x64) |" in R.database_markdown(small)


def test_sorted_zw_resolver_comment_and_line_removal():
    zw = result(ssn=-1, names=[], kind="hells_gate", confidence=0.75,
                detail="sorted-Zw SSN resolver: compares export names with 'Zw'")
    assert R.format_comment(zw) == "[syscall-resolver] sorted-Zw SSN resolver (hells_gate, confidence 0.75)"
    line = R.format_comment(result())
    assert R.remove_resolver_lines(None) == "" and R.remove_resolver_lines("") == ""
    assert R.remove_resolver_lines(line) == ""
    assert R.remove_resolver_lines("my note\n" + line) == "my note"
    assert R.remove_resolver_lines("a\n" + line + "\nb\n\n" + line) == "a\nb"
    assert R.remove_resolver_lines("untouched\n  [syscall-resolver] indented") == "untouched\n  [syscall-resolver] indented"


def test_truncated_reports_say_at_least():
    rows = [result(), result(address=0x140001020)]
    md = R.results_markdown(rows, title="Scan", truncated=True)
    text = R.results_plaintext(rows, title="Scan", truncated=True)
    assert "- at least 2 findings (direct 2); 2 with a resolved name" in md
    assert "at least 2 findings (direct 2); 2 with a resolved name" in text
    assert R.results_markdown(rows, title="Scan") == R.results_markdown(rows, title="Scan", truncated=False)
    assert "- 2 findings (direct 2)" in R.results_markdown(rows, title="Scan")
