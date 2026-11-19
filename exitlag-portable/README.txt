ExitLagSpoofer -- portable hardware identity reset for ExitLag
=============================================================

WHAT IT DOES
------------
Builds one synthetic hardware identity, stores it next to the exe, and
applies it to every Windows surface ExitLag can read for its trial
fingerprint. Rollback is one command.

Surfaces rewritten:
  - MachineGuid, ProductId, InstallDate
  - HARDWARE\DESCRIPTION\System\BIOS string set (manufacturer, model,
    serial, SKU, family, board, BIOS vendor/version/date)
  - HARDWARE\DESCRIPTION\System\SystemBiosVersion / SystemBiosDate
  - SYSTEM\CurrentControlSet\Control\SystemInformation string set
  - SMBIOS raw cache UUID (mssmbios\Data\SMBiosData, byte-patched)
  - NTFS volume serial of the volume holding ExitLag (boot sector)
  - MAC address of every physical adapter (driver NetworkAddress)
  - ExitLag app data, vendor registry keys and install-dir state files

Every mutation is written to original.dat BEFORE it is applied.

PORTABLE
--------
Single exe, .NET Framework 4.x (present on every Windows 10/11 install).
No installer, no service, no external packages.

  ExitLagSpoofer.exe            <- the tool
  profile.dat                   <- created on first run (identity)
  original.dat                  <- created on first run (backup)
  backup\                       <- ExitLag app state snapshots

Copy the exe anywhere, run it. State lives beside it. If the folder is
read-only it falls back to %ProgramData%\ExitLagSpoofer.

USAGE
-----
Double click, or:

  ExitLagSpoofer.exe
      opens a file picker, applies, launches ExitLag as the desktop user

  ExitLagSpoofer.exe "C:\Program Files\ExitLag\ExitLag.exe"
      apply straight to that path

  ExitLagSpoofer.exe -new "C:\...\ExitLag.exe"
      discard the stored identity and mint a fresh one

  ExitLagSpoofer.exe -verify
      live machine values next to the stored identity

  ExitLagSpoofer.exe -show
      dump profile and backup manifest

  ExitLagSpoofer.exe -restore
      put every original value back and re-import wiped app state

Flags:
  -nolaunch      do not start ExitLag after applying
  -elevated      launch ExitLag at admin integrity (default: user level)
  -skipregistry  skip MachineGuid / ProductId / BIOS strings
  -skipsmbios    skip the SMBIOS cache patch
  -skipvolume    skip the NTFS volume serial rewrite
  -skipnetwork   skip the MAC rotation
  -skipstate     skip the ExitLag state wipe
  -wipestate     also drop storage.db and log the account out
  -reboot        reboot after applying
  -quiet         no pause at the end

Windows needs admin for apply and restore; the exe re-launches itself
through UAC automatically.

TIMING
------
Live immediately: MachineGuid, ProductId, BIOS registry strings,
ExitLag app state, adapter MAC (after the automatic adapter restart).

Reboot required: SMBIOS cache UUID, volatile HARDWARE keys, and the
volume serial when the target volume could not be locked.

The system volume is usually locked while Windows is running. If the
volume step reports skipped, use -skipvolume and let the other
identifiers carry the profile, or move ExitLag to a data volume.

NOT SPOOFABLE FROM USERLAND
---------------------------
  Win32_Processor.ProcessorId   (CPUID)
  Win32_DiskDrive.SerialNumber  (storage stack)

Those need a kernel filter driver or a hypervisor. If ExitLag still
lands on the same machine after the reboot, that is the gap.

REBUILD
-------
  build.cmd

Compiles src\Program.cs with the stock .NET Framework csc.exe into
ExitLagSpoofer.exe. No SDK needed.
