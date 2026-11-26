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
