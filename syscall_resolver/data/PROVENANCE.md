# Provenance of `ssn_default.json.gz`

`ssn_default.json.gz` is the SSN database bundled with the plugin. It holds only
system service numbers and the matching `Nt*` export names. No code or other
content of the source DLLs is included.

## How it was produced

Generated on 2026-11-29 on a Windows 11 machine with

```
python tools/gen_default_table.py syscall_resolver/data/ssn_default.json.gz <DLL ...>
```

using the plugin's own core code (`core/syscall_dll.py`). For each DLL the
`mov eax, SSN` immediate of every exported `Nt*`/`Zw*` stub is decoded. For
x64 ntdll.dll the result was cross-checked against the order of the `Zw*`
exports sorted by address: both methods agreed on every function they share
(0 mismatches). One SSN per x64 ntdll.dll is not a system call in user mode
(`NtQuerySystemTime`, a jump to `RtlQuerySystemTime`); its number, `0x5a`,
comes from the sorted `Zw*` order. Tables of the same file version are merged
into one build. The output is deterministic (sorted keys, gzip mtime 0).

## Builds

| Build id | Numbering | Entries | Sources |
|---|---|---|---|
| 10.0.26100.9549-x64 | x64 | 1988 | ntdll.dll 490, win32u.dll 1498 |
| 10.0.26100.9711-x64 | x64 | 1988 | ntdll.dll 490, win32u.dll 1498 |
| 10.0.26100.9818-x64 | x64 | 1991 | ntdll.dll 490, win32u.dll 1501 |
| 10.0.26100.9974-x64 | x64 | 1991 | ntdll.dll 490, win32u.dll 1501 |
| 10.0.26100.9549-wow64 | wow64 | 2006 | ntdll.dll 510, win32u.dll 1496 |
| 10.0.26100.9711-wow64 | wow64 | 2006 | ntdll.dll 510, win32u.dll 1496 |
| 10.0.26100.9818-wow64 | wow64 | 2009 | ntdll.dll 510, win32u.dll 1499 |
| 10.0.26100.9974-wow64 | wow64 | 510 | ntdll.dll 510 (no WoW64 win32u.dll of this version was available) |

Observed differences: the ntdll.dll numbers are identical in all four builds.
win32u.dll 10.0.26100.9818 adds `NtDxgkGetContextQos`,
`NtDxgkSetContextQosOverride` and `NtUserDwmGetThreadDesktopID`, which
renumbers every win32k service from `0x115b` upwards (1151 x64 SSNs map to
different names before and after that update).

## Source files

| File | Version | SHA-256 |
|---|---|---|
| WinSxS\amd64_microsoft-windows-ntdll_31bf3856ad364e35_10.0.26100.9549_none_f49130e6ac39bae7\ntdll.dll | 10.0.26100.9549 | a378d703c3f155d71b57ac53891b5905dc1036d3e763d82980705d1e2a8dd17d |
| WinSxS\amd64_microsoft-windows-ntdll_31bf3856ad364e35_10.0.26100.9711_none_f4794670ac4bd9bc\ntdll.dll | 10.0.26100.9711 | 651ac9041af8e6b5ebd331d53163244c0a27d36d1433f0f15cac1f28c5f2e82c |
| WinSxS\amd64_microsoft-windows-ntdll_31bf3856ad364e35_10.0.26100.9818_none_f46dd70cac54a914\ntdll.dll | 10.0.26100.9818 | b072efaeac06c558b1ab71d7e91f2d7c14903262af53e33bd277edc4ce5aed21 |
| WinSxS\amd64_microsoft-windows-ntdll_31bf3856ad364e35_10.0.26100.9974_none_f46963fcac56f68b\ntdll.dll | 10.0.26100.9974 | a0f81bf5c610c0ff0a550adc020a58446f214790c748057bb575042e972e6a34 |
| WinSxS\amd64_microsoft-windows-win32k_31bf3856ad364e35_10.0.26100.9549_none_54adcc5f4a92d891\win32u.dll | 10.0.26100.9549 | aa252b1dbce963eaa7094132c611c1e05a0a373dc9d5e9a04016c10c361d4606 |
| WinSxS\amd64_microsoft-windows-win32k_31bf3856ad364e35_10.0.26100.9711_none_5495e1e94aa4f766\win32u.dll | 10.0.26100.9711 | d46a695db805e808efa63d1095ce3e1b6be9c0155dad405d444530efc1ed0362 |
| WinSxS\amd64_microsoft-windows-win32k_31bf3856ad364e35_10.0.26100.9818_none_548a72854aadc6be\win32u.dll | 10.0.26100.9818 | ad301c9614d1a769d165cd57d220c5000a5dacbab4b98c776c8f3d3ebf9876e4 |
| WinSxS\amd64_microsoft-windows-win32k_31bf3856ad364e35_10.0.26100.9974_none_5485ff754ab01435\win32u.dll | 10.0.26100.9974 | 5db5c7ceec0b8c19344d3720bb3548ad01831966d27d766204429d3147e46ecc |
| WinSxS\wow64_microsoft-windows-ntdll_31bf3856ad364e35_10.0.26100.9549_none_fee5db38e09a7ce2\ntdll.dll | 10.0.26100.9549 | 56770f0c0b47f313662444f3ecf77257be36f1b82ddb36be14555790fca2f430 |
| WinSxS\wow64_microsoft-windows-ntdll_31bf3856ad364e35_10.0.26100.9711_none_fecdf0c2e0ac9bb7\ntdll.dll | 10.0.26100.9711 | 23d7772221e7a763ccf3f3fe39592086eb3091603554c4981f0ab430fa2ca686 |
| WinSxS\wow64_microsoft-windows-ntdll_31bf3856ad364e35_10.0.26100.9818_none_fec2815ee0b56b0f\ntdll.dll | 10.0.26100.9818 | eb492ce252b541b95e785d917cd9d7a994c681ba556c4da4f4d4f12f21a3f093 |
| WinSxS\wow64_microsoft-windows-ntdll_31bf3856ad364e35_10.0.26100.9974_none_febe0e4ee0b7b886\ntdll.dll | 10.0.26100.9974 | 9c7dbc587db93e8294aced6c2571c1122726aeccfda8b5969c278cbd81d6b509 |
| WinSxS\wow64_microsoft-windows-win32k_31bf3856ad364e35_10.0.26100.9549_none_5f0276b17ef39a8c\win32u.dll | 10.0.26100.9549 | 848738a1faac8ddeab8f7d5c723b9fc55775fdb04de096d3c5b8496e46ab67b9 |
| WinSxS\wow64_microsoft-windows-win32k_31bf3856ad364e35_10.0.26100.9711_none_5eea8c3b7f05b961\win32u.dll | 10.0.26100.9711 | 31b7fe5ea35a8c0a79051c58c8e0ae1addcda323f661846b60dcfeb1152e5a1c |
| WinSxS\wow64_microsoft-windows-win32k_31bf3856ad364e35_10.0.26100.9818_none_5edf1cd77f0e88b9\win32u.dll | 10.0.26100.9818 | bd319b02be682c01dfc69fb678da82b10b54c2733d906054e0f9be2fcd5df2b7 |

Paths are relative to `C:\Windows`.

## Adding builds

Run the same command with the ntdll.dll / win32u.dll files of other Windows
versions (System32 for x64 numbering, SysWOW64 for WoW64 numbering), or load
such files at run time with **Syscall Resolver > Load SSN Table From File...**
and save the result with **Export SSN Database...**.
