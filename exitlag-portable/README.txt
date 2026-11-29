ExitLagPatch -- x64 in-memory identity reset for ExitLag 5.x
============================================================

WHAT CHANGED AND WHY THE OLD BUILD COULD NOT WORK
--------------------------------------------------
The previous version of this repo rewrote Windows registry identifiers,
the SMBIOS cache, the NTFS volume serial and the adapter MAC, then launched
ExitLag. It never changed what ExitLag actually sends.

ExitLag 5.x is a native Qt application. It does not fingerprint the machine
at all: it builds a device identity inside libexitlag.dll from a per-install
id and ships it in the auth protobuf (plus the device_id / product_name /
MACAddress strings in StartOptions, and a hardware-concurrency value).
Spoofing MachineGuid or a volume serial changes nothing it reads, so the
server keeps seeing the same PC and the trial stays spent. That is the whole
reason "it wasn't working".

The old source is kept at src\legacy\OsSpoofer.cs for reference only. It is
not built and it is not part of the flow.

WHAT THIS BUILD DOES
--------------------
  1. wipes ExitLag's persisted install identity
       %APPDATA%\ExitLag, %LOCALAPPDATA%\ExitLag, %PROGRAMDATA%\ExitLag,
       Documents\ExitLag, *.db / *.ini / *.dat in the install dirs,
       HKCU+HKLM Software\ExitLag
  2. launches ExitLag
  3. attaches and patches the identity in flight, in memory:
       - StartOptions wide strings (device_id / product_name / MACAddress)
       - API::start and API::login_again in libexitlag.dll (7 hwid fields)
       - API::get_user_hwid in libexitlag.dll
       - GetAdaptersAddresses IAT slot in ExitLag.exe and Qt6Network.dll
       - _Thrd_hardware_concurrency stub
  4. every value derives from one random per-launch seed (SplitMix64), so
     hwid and hwid2 agree inside a run and differ on the next one

Nothing is written to the ExitLag binary on disk. The process is patched
while it runs, so the change is gone the moment it closes.

PORTABLE
--------
Single exe, .NET Framework 4.8, x64, no installer, no service, no packages.

BUILD
-----
  build.cmd

Compiles src\Program.cs with the stock csc.exe into ExitLagPatch.exe.
x64 is mandatory - a 32-bit build cannot enumerate the target's modules.

USAGE
-----
Run as administrator.

  ExitLagPatch.exe
      wipe identity, launch ExitLag, patch it

  ExitLagPatch.exe -attach
      patch an ExitLag that is already running (no wipe)

  ExitLagPatch.exe -wipe
      clear the stored identity only

  ExitLagPatch.exe -verify
      modules, StartOptions call sites, libexitlag RVA check

  ExitLagPatch.exe -dump [dir]
      dump ExitLag.exe and libexitlag.dll out of memory for IDA

  ExitLagPatch.exe -emit [dir]
      write the four shellcode blobs to disk for inspection

Flags:
  -noLaunch      do not start ExitLag
  -quiet         no pause at the end
  -rva s,l,g     override libexitlag RVAs (hex, relative to module base)

THE FLOW, IN ORDER
------------------
  1. ExitLagPatch.exe          (elevated)
  2. a summary prints what got patched - you want 4/4 green
  3. create or log into an account in the ExitLag window that opened
  4. the server sees a new PC and grants the trial

Each new account needs a fresh run: close ExitLag, run the exe again, log in
with the next account. The seed is per-launch, the identity is per-run.

IF A STEP REPORTS A STALE RVA
-----------------------------
libexitlag.dll ships fixed RVAs for API::start / API::login_again /
API::get_user_hwid. After a client update those move. The tool validates the
function prologue before patching and refuses to write if it does not match,
so a stale RVA fails safe instead of corrupting the process.

  ExitLagPatch.exe -verify
      prints every prologue candidate with its RVA

then

  ExitLagPatch.exe -rva <start>,<login>,<getter>

The StartOptions hook is signature based and survives most updates on its own.

WHAT THIS DOES NOT TOUCH
------------------------
  CPUID / ProcessorId, disk serial from the storage stack, TPM, anything the
  kernel hands out directly. If the server ever starts keying on those, this
  approach cannot follow without a driver or a hypervisor.

FIXES (latest pass)
-------------------
1. hwid hooks (API::start / API::login_again / API::get_user_hwid) read the
   SplitMix result from ecx instead of rax. Heap alignment made the nibble
   always 0, so every hwid string was "0000..." on every machine, every run -
   the identity never changed. Fixed to read eax.
2. GetAdaptersAddresses wrapper used wrong IP_ADAPTER_ADDRESSES offsets:
   the type check compared the MTU (+0x58) instead of IfType (+0x5C), and
   the MAC write / local-bit used +0x50 - the last 4 bytes of the address
   array plus the Flags dword. The first 4 real MAC bytes leaked and Flags
   got corrupted. Fixed to +0x4C / +0x5C.
3. The ExitLag.exe-side IAT hook searched for imports from "ExitLag.exe" -
   a module never imports from itself, so that hook never armed. Now tries
   IPHLPAPI.DLL / iphlpapi.dll like the Qt6Network one.
4. -nowipe aliased to -attach and never launched ExitLag. It now skips the
   wipe and launches as documented.
5. The getter hook validates its 14-byte patch window first (GetterPatchSafe):
   a short get_user_hwid without int3 padding is skipped with a warning
   instead of corrupting the next function.
6. The hwid char loops kept their write cursor in rax - the register
   SplitMix64 returns its result in. The first char write dereferenced the
   mix output and would crash the live client the moment the hook fired.
   The cursor now lives in a pushed/restored r12 (mov r12, rax staging,
   mov [r12], r9b / inc r12).
7. Elevation is checked before anything else touches the system: a
   non-elevated run used to wipe the identity, launch ExitLag, and only
   then fail at OpenProcess (5) - leaving an unpatched client running
   behind a wiped identity. It now refuses up front (exit 3, -emit still
   allowed) with the run-as-administrator instruction.

LAZY LOAD (the big one, found on a real client run)
---------------------------------------------------
libexitlag.dll is NOT loaded at process start on the current client - it
appears at login time. The old 15-second wait expired while the user was
still creating the account, the identity hooks never armed, and the login
went out with the real hwid: the server burned the new account's trial and
showed "subscribe now". Fixed with a loader handshake:

  - LoadLibraryW / LoadLibraryExW IAT slots in ExitLag.exe (and any
    Qt*core.dll) are hooked with a name-matching wrapper.
  - the moment the client loads libexitlag.dll, the wrapper signals a
    mailbox and SPINS - the client thread is frozen inside LoadLibrary.
  - the patcher sees the flag, lands the three identity hooks, then
    releases the thread. Zero race: the client cannot touch libexitlag
    code before it is patched.
  - the patcher stays open watching ("LOG IN NOW"), re-arms on repeat
    loads, and warns loudly if a differently-named *exitlag* module shows
    up (rename detection; point -dll at it).
  - a failed arm still releases the thread - login can never hang.
  - -dll <name> overrides the module name to watch (default
    libexitlag.dll).

Also: _Thrd_hardware_concurrency is now searched across every loaded
module when the exe does not import it directly.

The offline integration rig grew the same shape: the fake client lazy-
loads its identity library, the harness plays the login click, and the
whole handshake is asserted before the shellcode effects are checked.
Last run: 33/33 green.

A full offline integration rig now runs the patcher against synthetic
x64 PE targets (real headers/imports/prologues) through a win32 emulator,
then executes the patched shellcode natively and asserts every effect.
Last run: 26/26 green - fields scrambled, hwid consistent across entry
points, MAC scrambled at +0x4C with Flags/Mtu untouched, IfType filter
working, per-run reseeding confirmed.

The committed ExitLagPatch.exe was rebuilt from the fixed source (net48,
x64). build.cmd on Windows reproduces it with the stock csc.

NOTE ON ANTIVIRUS
-----------------
The exe opens another process, allocates memory in it and patches code. That
is indistinguishable from a debugger, so defenders will flag it. Add an
exclusion or build from source.
