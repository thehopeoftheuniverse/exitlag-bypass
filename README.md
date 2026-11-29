# exitlag-bypass

x64 in-memory identity reset for ExitLag 5.x.

```
exitlag-portable/
  ExitLagPatch.exe        built tool (x64, .NET Framework 4.8)
  build.cmd               rebuild from source with stock csc.exe
  README.txt              usage and the full flow
  src/Program.cs          the patcher
  src/legacy/OsSpoofer.cs the old registry/SMBIOS spoofer, kept for reference
```

## Why the previous version never worked

It spoofed the wrong layer. The old tool rewrote `MachineGuid`, the BIOS
strings, the SMBIOS cache, the NTFS volume serial and the adapter MAC, then
launched ExitLag. ExitLag 5.x never reads any of that. It is a native Qt
client that builds its device identity inside `libexitlag.dll` and ships it in
the auth protobuf, so the machine looked identical to the server no matter how
many registry values changed.

## What this build does instead

1. Clears the persisted install identity (appdata, programdata, registry,
   `*.db` / `*.ini` / `*.dat` in the install dirs) so the client has to mint
   a fresh one.
2. Launches ExitLag.
3. Attaches and patches the identity while it is in flight:
   - `StartOptions` wide strings — `device_id`, `product_name`, `MACAddress`
   - `API::start`, `API::login_again`, `API::get_user_hwid` in `libexitlag.dll`
   - `GetAdaptersAddresses` IAT slot in `ExitLag.exe` and `Qt6Network.dll`
   - `_Thrd_hardware_concurrency`
4. Derives every value from one random per-launch seed (SplitMix64), so
   `hwid` and `hwid2` agree within a run and change on the next one.

Nothing is written to the ExitLag binary on disk — the patches live in the
process and disappear when it closes.

## Quick start

```
ExitLagPatch.exe            wipe, launch, patch
ExitLagPatch.exe -verify     modules + RVA check
ExitLagPatch.exe -dump dir   dump modules for IDA
```

Run elevated. See `exitlag-portable/README.txt` for the full flow, the stale
RVA recovery path and the `-rva` override.

## Status

- builds clean as C# 5 against .NET Framework 4.x (`build.cmd`, `/platform:x64`)
- all four shellcode blobs verified offline: full decode, every branch target
  on an instruction boundary (`-emit` writes them for inspection)
- `API::start` / `API::login_again` hook RVAs are validated against the
  function prologue; a stale RVA fails safe instead of corrupting the process

## Fixed in this pass

Six real bugs, five found in source review and one found by executing the
patched shellcode against a synthetic x64 target (see the live-test section
below):

1. **hwid hooks read the mix result from the wrong register.** `API::start`,
   `API::login_again` and `API::get_user_hwid` all did `mov r9d, ecx` after
   the SplitMix64 sequence — but the sequence leaves its result in `rax`.
   Every hwid character came from the low nibble of the `this` pointer
   (heap-aligned, so always 0): the hwid strings were an all-`'0'` repeat on
   every machine and every run. The server kept seeing the same device and
   the trial never reset. Now reads `eax`.
2. **`GetAdaptersAddresses` wrapper patched the wrong struct offsets.** The
   type filter compared `+0x58` (the MTU — always ≥ 6, so it never filtered)
   instead of `+0x5C` (`IfType`), and the MAC write / locally-administered
   bit used `+0x50` — which is `PhysicalAddress[4..7]` plus the first two
   bytes of `Flags`. First 4 real MAC bytes leaked every run and the adapter
   `Flags` dword got corrupted. Now `+0x4C` (the `PhysicalAddress` array)
   and `+0x5C`.
3. **The ExitLag.exe-side IAT hook could never install.** It looked for
   imports from `"ExitLag.exe"` — a module never imports from itself, so the
   exe's own `GetAdaptersAddresses` reads kept seeing real MACs. Now tries
   `IPHLPAPI.DLL` / `iphlpapi.dll`, same as the Qt6Network hook.
4. **`-nowipe` never launched.** It aliased to `-attach`, which refuses to
   start ExitLag — contradicting the documented "launch + patch, keep stored
   identity". It now skips the wipe and still launches.
5. **The getter patch could overrun a short function.** The 14-byte jump was
   written without checking the window; a trivial `lea; ret` getter would
   spill into the next function. `GetterPatchSafe` now requires a long
   window or int3 padding to the next boundary, and skips (with a warning)
   otherwise.
6. **The hwid char loops wrote through a register SplitMix destroys.**
   `API::start`, `API::login_again` and `API::get_user_hwid` kept their
   write cursor in `rax` — the same register the SplitMix64 sequence uses
   to return its result. The first character write dereferenced the mix
   output: a guaranteed access violation inside the live client the moment
   the hook fired. The cursor now lives in a pushed/restored `r12`
   (`mov r12, rax` staging, `mov [r12], r9b` / `inc r12` in the loop),
   ABI-safe on both hook bodies.
7. **Elevation is checked before anything else touches the system.** A
   non-elevated run used to wipe the identity, launch ExitLag, and only
   then fail at `OpenProcess` (error 5) — leaving an unpatched client
   running behind a wiped identity. It now refuses up front (exit 3,
   `-emit` still allowed) with the run-as-administrator instruction.
   The ExitLag client runs elevated because it loads a driver; the
   patcher needs the same token to open it.

## Offline live test (runs on a Linux bench)

A full integration rig exists alongside the tooling, and it models the
real client's lazy-load behavior:

- two structurally-real x64 PE images (real DOS/PE32+ headers, import
  descriptors, hint/name tables, IAT slots — including LoadLibraryW/ExW
  imports; the exact StartOptions call-site pattern; the exact libexitlag
  prologues and the padded getter), with the identity library **absent
  from the module list until the harness plays the login click**
- a win32 emulator (.so) that backs the patcher's `kernel32`/`advapi32`
  P/Invokes with a fixed RWX arena, handed over through a
  `DllImportResolver` — the patcher's own code does the scanning, import
  walking, trampoline emission and site patching against genuine PE bytes
- a handshake stage: the loader wrapper is called with the module name,
  registers the module, freezes on the go flag while the patcher lands
  the identity hooks, then returns the handle — every step asserted
- a native-execution stage: the patched shellcode runs on the host CPU
  under the win64 ABI (ctx thunk), and every functional effect is asserted

Last run: **33/33 green** — the loader watch arms in the exe and hooks
both loader slots; the identity is verified NOT armed pre-login; the
simulated login lands all three identity hooks through the spin
handshake (mailbox clean, handle returned); StartOptions fields scramble
as wide hex and reseed per run; the seven narrow `std::string` hwid
fields scramble as 32-char hex, pairwise distinct, byte-identical
between `API::start` and `API::login_again`; `get_user_hwid` returns
`this+0x50` with its string byte-equal to protobuf field 1; the adapter
wrapper scrambles the MAC at `+0x4C` with the locally-administered bit
set while leaving `Flags`/`Mtu`/`IfType` untouched, filters `IfType<6`,
and re-randomizes per call; the concurrency stub reads `mov eax,n ; ret`.

`exitlag-portable/ExitLagPatch.exe` was rebuilt from the fixed source
(.NET Framework 4.8 target, x64, Roslyn — `build.cmd` on Windows produces
the same binary with the stock csc). The four `-emit` blobs were regenerated
and decoded after the fix: `mov %eax,%r9d` lands after each SplitMix tail,
`cmpl $0x6,0x5c(%rcx)` / `lea 0x4c(%rcx)` / `andb`/`orb 0x4c(%rcx)` all
confirmed, no stale `ecx` read left anywhere.
