# Windows Syscall Resolver

A Binary Ninja plugin that finds Windows system-call stubs in x64 and x86 code
(direct and indirect syscalls, hooked ntdll stubs, Hell's Gate-style SSN
resolvers) and names them with per-build SSN (system service number) tables.

Everything below is implemented and covered by the test suite in `tests/`.

## What it detects

| Kind | Architecture | Byte pattern | SSN |
|---|---|---|---|
| `direct` | x64 | `mov r10, rcx; mov eax, SSN; syscall` as in ntdll/win32u (with the `test byte ptr [7FFE0308h], 1; jne` check), also with `int 2Eh`, with `mov eax` first, with the `49 89 CA` encoding of `mov r10, rcx`, or with up to four NOP-style padding instructions | immediate |
| `indirect` | x64 | the same SSN load followed by `jmp rel32`, `jmp qword ptr [rip+X]`, `jmp reg` or `mov reg, imm64; jmp reg`. When the target can be computed from the scanned bytes it is checked for a `syscall; ret` gadget | immediate |
| `hooked` | x64 | a slot in an array of ntdll-style stubs whose start was overwritten by `jmp rel32`, `jmp [rip+X]`, `mov rax/r11, imm64; jmp`, `push imm32; ret` or a jump after `mov r10, rcx` / `mov eax, SSN`, while the original `syscall` is still in the slot | inferred from clean neighbouring stubs (the Halo's Gate idea); the stride is learned from the array |
| `dynamic` | x64 | `mov r10, rcx` + `syscall` where EAX is not an immediate (Hell's Gate `HellDescent`, SysWhispers2-style stubs) | not known statically |
| `hells_gate` | x64 | the `4C 8B D1 B8` stub signature as the immediate of a `cmp`/`mov`/`push`, or as four byte compares, next to reads of a stub's SSN bytes (`[reg+4]`, `[reg+5]`, `cmp byte [reg+6/7], 0`); hook checks (`cmp byte [..], 0E9h`) or 0x20-stride arithmetic raise the score | not known statically |
| `sysenter` | x86 | `mov eax, SSN; [mov edx, esp]; sysenter`, the same through a `call` to a sysenter helper, and `mov edx, 7FFE0300h; call [edx]` | immediate |
| `int2e` | x86 | `mov eax, SSN; [lea edx, [esp+4]]; int 2Eh` (also through a `call`) | immediate |
| `wow64` | x86 | `mov eax, imm32; mov edx, imm32; call edx` (Windows 10/11 WoW64 ntdll) or `call dword ptr fs:[0C0h]` | low 16 bits of the immediate |

For `direct`, `indirect`, `sysenter` and `int2e` the immediate must have its
upper 16 bits clear. The byte sequences used as test vectors were copied from
Windows 11 24H2 ntdll.dll, win32u.dll and their WoW64 counterparts; ordinary
code such as `mov r10, rcx; mov eax, 1` in kernel32.dll is a regression test.

## Naming

Each finding gets the names its SSN has in the selected tables. Tables use one
of three numberings: `x64`, `wow64` (WoW64 numbers are the x64 numbers plus
WoW64-only services such as `NtWow64ReadVirtualMemory64`; x64 tables are the
fallback for `wow64` stubs) and `x86` (native 32-bit Windows).

**Bundled tables** (`syscall_resolver/data/ssn_default.json.gz`, see
`syscall_resolver/data/PROVENANCE.md`) cover Windows 11 24H2 file versions
10.0.26100.9549, .9711, .9818 and .9974, in `x64` and `wow64` numbering, from
ntdll.dll and win32u.dll. They show why the build matters: win32u.dll .9818
inserts three services and renumbers 1151 win32k SSNs.

**Your own tables:** open an ntdll.dll or win32u.dll of any version and run
*Build SSN Table From This View*, or use *Load SSN Table From File...*. SSNs are
read from the `mov eax, SSN` of every exported `Nt*`/`Zw*` stub; for ntdll the
address order of the `Zw*` exports is used as a cross-check and to fill numbers
whose user-mode stub is not a system call (`NtQuerySystemTime` on x64). The
table is identified by the DLL's file version, e.g. `10.0.26100.9818-x64`.
Tables added this way live for the session; *Export SSN Database...* saves
everything to a `.json.gz` file that the `databasePaths` setting can load
again.

**Confidence** is the pattern score of the stub (0.6 to 0.95) multiplied by
the share of the selected builds that agree on the first name. An SSN that no
table defines is multiplied by 0.5. It is a ranking value, not a probability.
When builds disagree, all candidate names are listed, most common first.

## What a scan changes

All changes of one scan form a single undo step.

- A comment `[syscall-resolver] NtAllocateVirtualMemory (SSN 0x18, direct, confidence 0.95)`
  at each finding, at the start of the containing instruction when a function
  covers the address. Earlier `[syscall-resolver]` lines are replaced; other
  comment text is kept.
- A `Syscall` tag with the same text: an address tag when a function covers the
  address (visible in the function views), a data tag otherwise. Re-scans
  refresh it instead of adding another one.
- A function that starts exactly at a stub with one unambiguous name is renamed
  to that name (with an `_<address>` suffix if the name is taken), but only
  while it still has an analysis-generated `sub_...` name. User, export, import
  and debug-info names are never changed.
- Such a function also gets the prototype from Binary Ninja's `ntdll.dll` type
  library (`Nt*` or `Zw*` spelling) if it has no user type yet.

## Commands

Under **Plugins > Syscall Resolver**:

| Command | Effect |
|---|---|
| Scan Binary | Scan the executable segments of the view (all readable segments if none is executable; the whole view for raw data). If the view has no architecture you are asked for x64 or x86. Runs as a cancellable background task and ends with a Markdown report. |
| Scan Current Function | Scan only the bytes of the current function. |
| Build SSN Table From This View | Add the table of the open ntdll.dll / win32u.dll (read from the file bytes) to the session. |
| Load SSN Table From File... | Add an ntdll.dll / win32u.dll file or an SSN database file to the session. |
| Export SSN Database... | Save the bundled, configured and session tables as one `.json.gz` database. |
| Show SSN Database | Report the known builds and the SSNs whose names differ between builds. |

## Settings

Group *Syscall Resolver* (`syscall_resolver.*`):

| Key | Default | Meaning |
|---|---|---|
| `build` | empty | Restrict naming to matching builds: an exact id (`10.0.26100.9818-x64`), a version (`10.0.26100.9818`), a build number (`26100`) or `build.revision` (`26100.9818`). An unknown value is reported and ignored. |
| `minConfidence` | 0.0 | Drop findings below this confidence. |
| `executableOnly` | true | Scan executable segments only. |
| `addComments`, `addTags` | true | Write comments / tags. |
| `renameFunctions`, `applyPrototypes` | true | Rename `sub_...` stub functions / apply `ntdll.dll` prototypes. |
| `showReport` | true | Show the Markdown report after a scan. |
| `databasePaths` | empty | Extra `.json` / `.json.gz` SSN databases merged before each scan. |

## Limitations

- Detection works on byte patterns; there is no data-flow analysis. SSNs that
  are computed at run time (`dynamic`, `hells_gate`) are reported without a
  number or name.
- A name is only as good as the table: an SSN hard-coded for another Windows
  version can belong to a different function in the bundled builds. Load the
  ntdll.dll / win32u.dll of the targeted version and set `build`.
- No tables for native 32-bit Windows are bundled; `sysenter`/`int2e` stubs are
  named only after you load a 32-bit ntdll.dll.
- Hooked-stub recovery needs at least three clean stubs in a regular array.
- The resolver heuristic targets the code shapes that common compilers emit
  for Hell's Gate-like loops; obfuscated resolvers can be missed.
- ARM64 is not supported. Prototypes exist only for functions that Binary
  Ninja's `ntdll.dll` type library describes (not for `NtUser*`/`NtGdi*`).
- The Binary Ninja glue is tested against an offline fake of the Binary Ninja
  API. Where a Binary Ninja installation is present, a test parses its Python
  API sources and checks that every function and method the plugin calls
  exists there with the same parameters as in the fake (checked against
  Binary Ninja 6.0). The test suite does not drive a running Binary Ninja
  instance.

The plugin makes no network connections and collects no telemetry.

## Development

```
python -m pytest tests/ -v
```

Requires only `pytest` (Python 3.10 to 3.13; the core is standard library
only). Tests that read the real `ntdll.dll`, `win32u.dll` (System32 and
SysWOW64), `kernel32.dll`, `kernelbase.dll` and `user32.dll` run only where
those files exist. With `SYSCALL_RESOLVER_SURVEY=1` an extra test scans every
PE file in System32 and fails if any `hooked`, `dynamic`, `hells_gate` or
`indirect` finding appears; on Windows 11 24H2 (10.0.26100.9818) it passes over
the 4310 x64/x86 PE files there. `tools/gen_default_table.py` regenerates the bundled database from
DLL files (see `PROVENANCE.md`).

Layout: `syscall_resolver/core/` holds all logic and does not import
`binaryninja`; `bn_adapter.py` converts between Binary Ninja objects and core
results; `plugin.py` registers the commands and settings.

## License

MIT, see `LICENSE`.
