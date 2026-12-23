# Windows Syscall Resolver

A Binary Ninja plugin that finds Windows system-call stubs in x64 and x86 code
(direct and indirect syscalls, hooked ntdll stubs, Hell's Gate-style SSN
resolvers) and names them with per-build SSN (system service number) tables
that it builds from the ntdll.dll and win32u.dll files you give it.

Everything below is implemented and covered by the test suite in `tests/`.

## Installation

Install it from the Extension Manager (`Plugins > Manage Extensions`) once it
is listed there, or copy (or clone) this repository into the Binary Ninja
user plugin directory (`Plugins > Open Plugin Folder...`) and restart Binary
Ninja. It needs Binary Ninja build 10601 or later with Python 3 and no other
packages.

## What it detects

| Kind | Architecture | Byte pattern | SSN |
|---|---|---|---|
| `direct` | x64 | `mov r10, rcx; mov eax, SSN; syscall` as in ntdll/win32u (with the `test byte ptr [7FFE0308h], 1; jne` check), also with `int 2Eh`, with `mov eax` first, with `mov rax, SSN` (`48 C7 C0`) as the load, with the `49 89 CA` encoding of `mov r10, rcx`, or with up to four NOP-style padding instructions. Up to three argument moves (register to register, or to and from `[rsp+X]`) that write neither EAX/RAX, RSP nor R10 may sit before the `syscall` / `int 2Eh`; such stubs score at most 0.85 | immediate |
| `indirect` | x64 | the same SSN load followed by `jmp rel32`, `jmp qword ptr [rip+X]`, `jmp qword ptr [reg]` / `[reg+X]`, `jmp reg`, `mov reg, imm64; jmp reg`, or a `jmp rel8` that lands on a `syscall; ret` gadget. When the target can be computed from the scanned bytes it is checked for a `syscall; ret` gadget | immediate |
| `hooked` | x64 | a slot in an array of ntdll-style stubs whose start was overwritten by `jmp rel32`, `jmp [rip+X]`, `mov rax/r11, imm64; jmp`, `push imm32; ret` or a jump after `mov r10, rcx` / `mov eax, SSN`, while the original `syscall` is still in the slot | inferred from clean neighbouring stubs (the Halo's Gate idea); the stride is learned from the array |
| `dynamic` | x64 | `mov r10, rcx` + `syscall` where EAX is not an immediate (Hell's Gate `HellDescent`, SysWhispers2-style stubs), and `mov r10, rcx; jmp reg` right after the four argument registers are restored from the home space (`mov rcx, [rsp+8]` ... `mov r9, [rsp+20h]`, the SysWhispers3 "jumper" shape) | not known statically |
| `hells_gate` | x64 | the `4C 8B D1 B8` stub signature as the immediate of a `cmp`/`mov`/`push`, or as four byte compares, next to reads of a stub's SSN bytes (`[reg+4]`, `[reg+5]`, `cmp byte [reg+6/7], 0`); hook checks (`cmp byte [..], 0E9h`) or 0x20-stride arithmetic raise the score. The kind also covers sorted-Zw resolvers (SysWhispers2/3, FreshyCalls): a compare of an export name with the word `'Zw'` (`cmp word ptr [..], 775Ah`, `cmp ax, 775Ah` or `cmp eax, 775Ah`) with an export-directory read (`[reg+3Ch]` or `[reg+88h]`, not based on RSP or RBP) up to 64 bytes before or 160 bytes after it (scored lower unless a `[reg+3Ch]` load leads to a `[reg+88h]` load through a shared register); their comment says "sorted-Zw SSN resolver" | not known statically |
| `sysenter` | x86 | `mov eax, SSN; [mov edx, esp]; sysenter`, the same through a `call` to a sysenter helper, and `mov edx, 7FFE0300h; call [edx]` (or `call edx`) | immediate |
| `int2e` | x86 | `mov eax, SSN; [lea edx, [esp+4]]; int 2Eh` (also through a `call`) | immediate |
| `wow64` | x86 | `mov eax, imm32; mov edx, imm32; call edx` (Windows 10/11 WoW64 ntdll) or `call dword ptr fs:[0C0h]` | low 16 bits of the immediate |

For `direct`, `indirect`, `sysenter` and `int2e` the immediate must have its
upper 16 bits clear. The test vectors are assembled in `tests/synth.py` from
the documented x86/x64 instruction encodings, in the stub layouts that Windows
uses; no bytes are taken from Windows files. Ordinary code such as
`mov r10, rcx; mov eax, 1` is a regression test.

## Naming

Each finding gets the names its SSN has in the SSN tables you added. Tables
use one of three numberings: `x64`, `wow64` (WoW64 numbers are the x64 numbers
plus WoW64-only services such as `NtWow64ReadVirtualMemory64`; x64 tables are
the fallback for `wow64` stubs) and `x86` (native 32-bit Windows).

**No table is bundled.** SSNs change between Windows builds, sometimes between
monthly updates of one version, and the plugin does not redistribute data
taken from Windows files. Add the tables you need from your own files:

- Open an ntdll.dll or win32u.dll of the targeted version and run *Build SSN
  Table From This View*, or pick such a file with *Load SSN Table From
  File...* (`System32` files give x64 numbering, `SysWOW64` files WoW64
  numbering). SSNs are read from the `mov eax, SSN` of every exported
  `Nt*`/`Zw*` stub; for ntdll the address order of the `Zw*` exports is used as
  a cross-check and to fill numbers whose user-mode stub is not a system call
  (`NtQuerySystemTime` on x64). The table is identified by the DLL's file
  version, e.g. `10.0.26100.9818-x64`. A DLL dumped from memory
  (section-aligned layout) is read as a loaded image when the file layout
  gives no SSNs; the log says so.
- Tables added this way live for the session. *Export SSN Database...* saves
  them to a `.json.gz` file; list such files in the `databasePaths` setting to
  merge them before every scan, or add one with *Load SSN Table From File...*.
  `tools/build_ssn_database.py` writes the same file format from DLL files
  outside Binary Ninja.

Until a table is added, findings are reported with their SSN but without a
name, and the scan report says how to add a table.

**Confidence** is the pattern score of the stub (0.6 to 0.95) multiplied by
the share of the selected builds that define this SSN and agree on the first
name. An SSN that no
table defines is multiplied by 0.5. It is a ranking value, not a probability.
When builds disagree, all candidate names are listed, most common first (the
report shortens a list longer than 512 characters to `... (+N more)`).

## What a scan changes

All changes of one scan form a single undo step.

- A comment `[syscall-resolver] NtAllocateVirtualMemory (SSN 0x18, direct, confidence 0.95)`
  at each finding, at the start of the containing instruction when a function
  covers the address. Earlier `[syscall-resolver]` lines are replaced; other
  comment text is kept.
- A `Syscall` tag with the same text: an address tag when a function covers the
  address (visible in the function views), a data tag otherwise. Re-scans
  refresh it instead of adding another one. *Remove Syscall Resolver
  Annotations* removes these comment lines and tags again.
- A function that starts exactly at a stub with one unambiguous name is renamed
  to that name (with an `_<address>` suffix if the name is taken), but only
  while it still has an analysis-generated `sub_...` name. User, export, import
  and debug-info names are never changed.
- Such a function also gets the prototype from Binary Ninja's `ntdll.dll` type
  library (`Nt*` or `Zw*` spelling) if it has no user type yet.

## The scan report

Besides the table of findings, the report (and the log) states:

- how many findings the `minConfidence` setting hid;
- for findings with an SSN whose numbering (`x64`, `wow64` or `x86`) no
  selected table has, that they have no name and carry the 0.5 no-name factor
  in their confidence;
- `syscall` / `int 2Eh` (x64) or `sysenter` / `int 2Eh` (x86) instructions
  that no finding explains, with their count and the first 10 addresses: shared
  `syscall; ret` gadgets, `sysenter` helpers or stub shapes the detectors do
  not know. Only byte matches at an instruction start inside a function count,
  so the list stays empty for code that Binary Ninja has not analysed. The
  search stops after 10000 unexplained byte matches per 1 MiB region (and
  10000 in the whole scan), and the count is then printed as "at least N";
- "at least N findings" when the scan stopped at its cap of 250000 findings.

## Commands

Under **Plugins > Syscall Resolver**:

| Command | Effect |
|---|---|
| Scan Binary | Scan the executable segments of the view (all readable segments if none is executable; the whole view for raw data). If the view has no architecture you are asked for x64 or x86. The view is read in 1 MiB regions, and the report lists any region that could not be fully scanned. |
| Scan Current Function | Scan only the bytes of the current function. |
| Build SSN Table From This View | Add the table of the open ntdll.dll / win32u.dll (read from the file bytes) to the session. |
| Load SSN Table From File... | Add an ntdll.dll / win32u.dll file or an SSN database file to the session. A database file is added completely or, if one of its builds conflicts with the session, not at all. |
| Export SSN Database... | Save the tables of the configured database files and of this session as one database: gzip-compressed JSON unless the file name ends in `.json`. |
| Show SSN Database | Report the known builds and the SSNs whose names differ between builds. |
| Remove SSN Table From Session... | Choose one build that *Build SSN Table From This View* or *Load SSN Table From File...* added and drop it from the session (files listed in `databasePaths` are not affected). |
| Remove Syscall Resolver Annotations | Remove the `[syscall-resolver]` comment lines (other comment text is kept) and the `Syscall` tags this plugin wrote, as one undo step. Function names and prototypes are left as they are, because they cannot be told apart from your own edits. |

Every command except the file dialogs runs as a cancellable background task
with progress in the status bar. A scan can also be cancelled while it
annotates; the annotations made so far form one undo step. An export is
written to a new, uniquely named temporary file next to the target and then
renamed over it, so the target is only ever replaced by a complete file. The
plugin never deletes files: if writing fails, the error names the unfinished
temporary file, which may remain.

## Settings

Group *Syscall Resolver* (`syscall_resolver.*`):

| Key | Title | Default | Meaning |
|---|---|---|---|
| `build` | Windows build | empty | Restrict naming to matching builds: an exact id (`10.0.26100.9818-x64`), a version (`10.0.26100.9818`), a build number (`26100`) or `build.revision` (`26100.9818`). An unknown value is reported and ignored. |
| `minConfidence` | Minimum confidence | 0.0 | Drop findings below this confidence; the report says how many were hidden. |
| `executableOnly` | Scan executable segments only | true | Scan executable segments only. |
| `addComments` | Add comments | true | Write comments. |
| `addTags` | Add tags | true | Write tags. |
| `renameFunctions` | Rename stub functions | true | Rename `sub_...` stub functions. |
| `applyPrototypes` | Apply Nt* prototypes | true | Apply `ntdll.dll` prototypes. |
| `showReport` | Show report | true | Show the Markdown report after a scan. |
| `databasePaths` | Extra SSN databases | empty | Extra `.json` / `.json.gz` SSN databases merged before each scan. |

## Limitations

- No SSN table is bundled: names come only from the ntdll.dll / win32u.dll
  files and database files you add (see Naming). Until then, findings carry
  their SSN but no name.
- Detection works on byte patterns; there is no data-flow analysis. SSNs that
  are computed at run time (`dynamic`, `hells_gate`) are reported without a
  number or name.
- A name is only as good as the table: an SSN hard-coded for another Windows
  version can belong to a different function in the builds you loaded. Load
  the ntdll.dll / win32u.dll of the targeted version and set `build`.
- `sysenter`/`int2e` stubs (native 32-bit Windows) are named only after you
  load a native 32-bit ntdll.dll.
- Hooked-stub recovery needs at least three clean stubs in a regular array.
- The resolver heuristic targets the code shapes that common compilers emit
  for Hell's Gate-like loops and sorted-Zw resolvers; obfuscated resolvers can
  be missed.
- SysWhispers (v1) stubs that select one of several per-build SSNs with
  version checks are not decoded: their shared `mov r10, rcx; syscall`
  epilogue is reported as `dynamic`.
- Removing annotations does not undo renames or prototypes; use Binary
  Ninja's undo for those.
- ARM64 is not supported. Prototypes exist only for functions that Binary
  Ninja's `ntdll.dll` type library describes (not for `NtUser*`/`NtGdi*`).
- The Binary Ninja glue is tested against an offline fake of the Binary Ninja
  API. Where a Binary Ninja installation is present, a test parses its Python
  API sources and checks that every function and method the plugin calls
  exists there with the same parameters as in the fake (checked against
  Binary Ninja 6.0). The test suite does not drive a running Binary Ninja
  instance.

The plugin makes no network connections and collects no telemetry.

## Prior art

This plugin builds on public research by others, and we are grateful to
everyone named here. The code shapes its detectors look for, and the ways it
derives SSN tables, were described and published by these people and
projects; this plugin is only a small, partial helper that recognizes some of
those documented patterns inside Binary Ninja.

Techniques whose code shapes the detectors recognize:

- [Hell's Gate](https://github.com/am0nsec/HellsGate) by Paul Laîné
  (@am0nsec) and smelly__vx (@RtlMateusz) reads a stub's SSN at run time; its
  shapes are what the `hells_gate` and `dynamic` findings describe. The
  repository states no license.
- [Halo's Gate](https://blog.sektor7.net/#!res/2021/halosgate.md), described
  by reenz0h (SEKTOR7), takes the SSN of a hooked stub from its unhooked
  neighbours; `hooked` findings rest on this idea.
- [Tartarus' Gate](https://github.com/trickster0/TartarusGate) by trickster0
  extends it to more hooking styles. The repository states no license.
- [SysWhispers2](https://github.com/jthuraisamy/SysWhispers2) by @Jackson_T
  and @modexpblog and [SysWhispers3](https://github.com/klezVirus/SysWhispers3)
  by klezVirus (both Apache License 2.0) generate direct and indirect
  system-call stubs.

Ways of deriving SSN tables:

- Sorting the `Zw*` exports by address, popularized by @modexpblog and
  described in MDSec's post
  [Bypassing User-Mode Hooks and Direct Invocation of System Calls for Red Teams](https://www.mdsec.co.uk/2020/12/bypassing-user-mode-hooks-and-direct-invocation-of-system-calls-for-red-teams/),
  and implemented in [FreshyCalls](https://github.com/crummie5/FreshyCalls) by
  crummie5 (Mozilla Public License 2.0). This plugin uses it as a cross-check.
- Per-build system-call tables: [windows-syscalls](https://github.com/j00ru/windows-syscalls)
  by Mateusz "j00ru" Jurczyk (no license stated) and
  [SyscallTables](https://github.com/hfiref0x/SyscallTables) by hfiref0x
  (BSD 2-Clause License). SyscallDumper in
  [AtomicSyscall](https://github.com/daem0nc0re/AtomicSyscall) by daem0nc0re
  (BSD 3-Clause License) dumps such tables from ntdll.dll and win32u.dll.

Related analysis tools, each of which does much more in its own field:

- [NtRays](https://github.com/can1357/NtRays) by can1357 (BSD 3-Clause
  License), a Hex-Rays plugin that, among much else, lifts `syscall`
  instructions with `Nt*` signatures.
- The DirectSystemCalls plugin of
  [Volatility 3](https://github.com/volatilityfoundation/volatility3) by the
  Volatility Foundation (Volatility Software License 1.0) finds direct system
  calls in process memory.
- [Syscaller](https://github.com/carstein/Syscaller) by carstein (no license
  stated) annotates system calls with their arguments in Binary Ninja.
- A [Binary Ninja script](https://gist.github.com/h4z31/67ec286fbb05fb7553ff0e453afbeca3)
  by h4z31 (no license stated) maps the SSNs of the `Zw*` functions of the
  local ntdll.dll.

No code from these projects is used; this implementation follows the public
descriptions of these techniques and the x86/x64 instruction encodings
documented in the Intel Software Developer's Manual, and it builds SSN tables
only from files the user provides. This plugin is not affiliated with or
endorsed by any of these projects or their authors, and any mistakes in it are
ours alone.

## Development

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

Python 3.10 to 3.13 are supported and the core is standard library only. The
tests replace Binary Ninja with an offline fake of its Python API
(`tests/fake_binaryninja`), so no Binary Ninja installation is needed. The
last command fails when the line and branch coverage of
`syscall_resolver/core/` is below 90%. All test data is synthetic
(`tests/synth.py`). `tools/build_ssn_database.py` writes an SSN database file
from DLL files you supply; it is not used at run time.

Machine-dependent tests are skipped unless they are enabled:

| Environment variable | Effect |
|---|---|
| `SYSCALL_RESOLVER_REAL_BINARIES=1` | Also test against the real `ntdll.dll`, `win32u.dll` (System32 and SysWOW64), `kernel32.dll`, `kernelbase.dll` and `user32.dll` of the machine (Windows). The files are only read in place. |
| `SYSCALL_RESOLVER_SURVEY=1` | Scan every PE file in System32 and fail if any `hooked`, `dynamic`, `hells_gate` or `indirect` finding appears (slow). On Windows 11 24H2 (10.0.26100.9818) it passes over the 4310 x64/x86 PE files there. |
| `SYSCALL_RESOLVER_PERF=1` | Also apply the tight wall-clock bounds of the performance tests. Without it those tests only catch algorithmic regressions. |
| `BN_PYTHON_API=<dir>` | The directory that contains Binary Ninja's `binaryninja` Python package, for the test that compares the fake API with the real one. Without it the usual installation directories are tried, and the test is skipped when none is found. |

Layout: `syscall_resolver/core/` holds all logic, does not import
`binaryninja` and does no file I/O; `bn_adapter.py` converts between Binary
Ninja objects and core results and reads and writes files; `plugin.py`
registers the commands and settings.

## License

Third-party notices: `.github/workflows/release.yml` is the release workflow
of [Vector35/sample_plugin](https://github.com/Vector35/sample_plugin) (MIT
License), copied unmodified as that repository invites. The test stand-in
`tests/fake_binaryninja` mirrors names, signatures and enumeration values of
the [Binary Ninja Python API](https://github.com/Vector35/binaryninja-api)
(MIT License); its implementation is written for these tests. The repository
contains no files or data taken from Windows.

MIT, see [LICENSE](LICENSE).
