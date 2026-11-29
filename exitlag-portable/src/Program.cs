// ---------------------------------------------------------------------------
//  ExitLagPatch
//  x64 in-process identity patcher for ExitLag 5.x
//
//  The old build of this repo rewrote Windows registry / SMBIOS / volume / MAC
//  values. ExitLag 5.x does not read the machine for its trial fingerprint: it
//  builds a device id inside libexitlag.dll from a per-install identity and
//  ships it in the auth protobuf. Spoofing the OS changes nothing it looks at,
//  which is why the previous build never worked.
//
//  This build does what actually moves the needle:
//
//    1. wipes ExitLag's persisted install identity (appdata / programdata /
//       registry / *.db) so the client has to mint a fresh one
//    2. launches ExitLag
//    3. attaches and rewrites the identity in flight, in memory:
//         - StartOptions wide-string fields (device_id / product_name / MACAddress)
//         - API::start, API::login_again, API::get_user_hwid  in libexitlag.dll
//         - GetAdaptersAddresses IAT slot  (MAC in the adapter walk)
//    4. every value derives from one random per-launch seed, so hwid and hwid2
//       agree within a run and change on the next one
//
//  .NET Framework 4.x, single source file, zero external packages, x64.
//  Build with build.cmd -> dist\ExitLagPatch.exe
//
//  Modes
//    ExitLagPatch.exe                  wipe + launch + patch
//    ExitLagPatch.exe -attach          patch an already running ExitLag
//    ExitLagPatch.exe -wipe            wipe persisted identity and exit
//    ExitLagPatch.exe -nowipe          launch + patch, keep stored identity
//    ExitLagPatch.exe -verify          report modules, pattern hits, no writes
//    ExitLagPatch.exe -dump [dir]      dump ExitLag.exe + libexitlag.dll for IDA
//
//  Flags
//    -noLaunch     do not start ExitLag
//    -quiet        no pause at the end
//    -rva s,l,g    override the libexitlag RVAs (hex, relative to module base)
// ---------------------------------------------------------------------------

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace ExitLagPatch
{
    internal sealed class Options
    {
        public string Mode = "run";
        public bool NoLaunch;
        public bool NoWipe;
        public bool Quiet;
        public string DumpDir = "dump";
        public string LibModule = "libexitlag.dll";
        public ulong RvaStart = 0x65B90;
        public ulong RvaLogin = 0x66200;
        public ulong RvaGetter = 0x0E370;
        public bool RvaOverridden;
        public string[] RawArgs;
    }

    // -----------------------------------------------------------------------
    //  console
    // -----------------------------------------------------------------------
    internal static class Log
    {
        public static bool Quiet;

        private static void W(string tag, ConsoleColor color, string msg)
        {
            ConsoleColor prev = Console.ForegroundColor;
            try
            {
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.Write("  [ ");
                Console.ForegroundColor = color;
                Console.Write(tag);
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.Write(" ]  ");
                Console.ForegroundColor = ConsoleColor.Gray;
                Console.WriteLine(msg);
            }
            finally { Console.ForegroundColor = prev; }
        }

        public static void Step(string m)
        {
            ConsoleColor prev = Console.ForegroundColor;
            try
            {
                Console.ForegroundColor = ConsoleColor.Cyan;
                Console.WriteLine();
                Console.WriteLine("  ==> " + m);
            }
            finally { Console.ForegroundColor = prev; }
        }

        public static void Ok(string m) { W(" OK ", ConsoleColor.Green, m); }
        public static void Info(string m) { W("INFO", ConsoleColor.Cyan, m); }
        public static void Warn(string m) { W("WARN", ConsoleColor.Yellow, m); }
        public static void Fail(string m) { W("FAIL", ConsoleColor.Red, m); }
        public static void Dbgr(string m) { if (!Quiet) W("DBG ", ConsoleColor.DarkMagenta, m); }

        public static void Hex(string label, ulong value)
        {
            if (Quiet) return;
            W("DBG ", ConsoleColor.DarkMagenta,
              string.Format(CultureInfo.InvariantCulture, "{0}: 0x{1:X}", label, value));
        }

        public static void Banner()
        {
            Console.WriteLine();
            ConsoleColor prev = Console.ForegroundColor;
            try
            {
                Console.ForegroundColor = ConsoleColor.Magenta;
                Console.WriteLine("  ExitLagPatch  -  x64 in-memory identity patch");
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.WriteLine("  ------------------------------------------------");
            }
            finally { Console.ForegroundColor = prev; }
        }
    }

    // -----------------------------------------------------------------------
    //  native
    // -----------------------------------------------------------------------
    internal static class Native
    {
        public const uint PROCESS_ALL_ACCESS = 0x001F0FFF;
        public const uint MEM_COMMIT = 0x1000;
        public const uint MEM_RESERVE = 0x2000;
        public const uint MEM_RELEASE = 0x8000;
        public const uint PAGE_READWRITE = 0x04;
        public const uint PAGE_EXECUTE_READWRITE = 0x40;
        public const uint PAGE_NOACCESS = 0x01;
        public const uint PAGE_GUARD = 0x100;
        public const uint TH32CS_SNAPPROCESS = 0x00000002;
        public const uint TH32CS_SNAPMODULE = 0x00000008;
        public const uint TH32CS_SNAPMODULE32 = 0x00000010;
        public const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
        public const uint TOKEN_QUERY = 0x0008;
        public const uint SE_PRIVILEGE_ENABLED = 0x00000002;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct PROCESSENTRY32W
        {
            public uint dwSize;
            public uint cntUsage;
            public uint th32ProcessID;
            public IntPtr th32DefaultHeapID;
            public uint th32ModuleID;
            public uint cntThreads;
            public uint th32ParentProcessID;
            public int pcPriClassBase;
            public uint dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szExeFile;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct MODULEENTRY32W
        {
            public uint dwSize;
            public uint th32ModuleID;
            public uint th32ProcessID;
            public uint GlblcntUsage;
            public uint ProccntUsage;
            public IntPtr modBaseAddr;
            public uint modBaseSize;
            public IntPtr hModule;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
            public string szModule;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szExePath;
        }

        // x64 layout: SIZE_T RegionSize lands on an 8 byte boundary at 24,
        // PartitionId sits in the padding at 20. Explicit offsets keep this
        // correct on every build of the struct Windows ships.
        [StructLayout(LayoutKind.Explicit, Size = 48)]
        public struct MEMORY_BASIC_INFORMATION64
        {
            [FieldOffset(0)] public ulong BaseAddress;
            [FieldOffset(8)] public ulong AllocationBase;
            [FieldOffset(16)] public uint AllocationProtect;
            [FieldOffset(24)] public ulong RegionSize;
            [FieldOffset(32)] public uint State;
            [FieldOffset(36)] public uint Protect;
            [FieldOffset(40)] public uint Type;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct LUID { public uint LowPart; public int HighPart; }

        [StructLayout(LayoutKind.Sequential)]
        public struct LUID_AND_ATTRIBUTES { public LUID Luid; public uint Attributes; }

        [StructLayout(LayoutKind.Sequential)]
        public struct TOKEN_PRIVILEGES
        {
            public uint PrivilegeCount;
            public LUID_AND_ATTRIBUTES Privilege;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool ReadProcessMemory(IntPtr process, IntPtr address,
            byte[] buffer, IntPtr size, out IntPtr read);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool WriteProcessMemory(IntPtr process, IntPtr address,
            byte[] buffer, IntPtr size, out IntPtr written);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr VirtualAllocEx(IntPtr process, IntPtr address,
            IntPtr size, uint allocationType, uint protect);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool VirtualFreeEx(IntPtr process, IntPtr address,
            IntPtr size, uint freeType);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool VirtualProtectEx(IntPtr process, IntPtr address,
            IntPtr size, uint newProtect, out uint oldProtect);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr VirtualQueryEx(IntPtr process, IntPtr address,
            out MEMORY_BASIC_INFORMATION64 info, IntPtr length);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool FlushInstructionCache(IntPtr process, IntPtr address, IntPtr size);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint pid);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool Process32FirstW(IntPtr snapshot, ref PROCESSENTRY32W entry);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool Process32NextW(IntPtr snapshot, ref PROCESSENTRY32W entry);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool Module32FirstW(IntPtr snapshot, ref MODULEENTRY32W entry);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool Module32NextW(IntPtr snapshot, ref MODULEENTRY32W entry);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool IsWow64Process(IntPtr process, out bool wow64);

        [DllImport("kernel32.dll")]
        public static extern IntPtr GetCurrentProcess();

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool LookupPrivilegeValueW(string system, string name, out LUID luid);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll,
            ref TOKEN_PRIVILEGES newState, uint bufferLength, IntPtr previousState, IntPtr returnLength);

        // SeDebugPrivilege is not granted to an elevated token by default in
        // every policy; opening a protected process fails without it.
        public static bool EnableDebugPrivilege()
        {
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out token))
                return false;
            try
            {
                LUID luid;
                if (!LookupPrivilegeValueW(null, "SeDebugPrivilege", out luid)) return false;
                var tp = new TOKEN_PRIVILEGES();
                tp.PrivilegeCount = 1;
                tp.Privilege.Luid = luid;
                tp.Privilege.Attributes = SE_PRIVILEGE_ENABLED;
                if (!AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero))
                    return false;
                return Marshal.GetLastWin32Error() == 0;
            }
            finally { CloseHandle(token); }
        }
    }

    // -----------------------------------------------------------------------
    //  process / module helpers
    // -----------------------------------------------------------------------
    internal static class Proc
    {
        public static uint FindPid(string exeName)
        {
            IntPtr snap = Native.CreateToolhelp32Snapshot(Native.TH32CS_SNAPPROCESS, 0);
            if (snap == new IntPtr(-1)) return 0;
            try
            {
                var entry = new Native.PROCESSENTRY32W();
                entry.dwSize = (uint)Marshal.SizeOf(typeof(Native.PROCESSENTRY32W));
                if (!Native.Process32FirstW(snap, ref entry)) return 0;
                do
                {
                    if (string.Equals(entry.szExeFile, exeName, StringComparison.OrdinalIgnoreCase))
                        return entry.th32ProcessID;
                    entry.dwSize = (uint)Marshal.SizeOf(typeof(Native.PROCESSENTRY32W));
                } while (Native.Process32NextW(snap, ref entry));
                return 0;
            }
            finally { Native.CloseHandle(snap); }
        }

        public static ulong ModuleBase(uint pid, string moduleName, out uint moduleSize)
        {
            moduleSize = 0;
            IntPtr snap = Native.CreateToolhelp32Snapshot(
                Native.TH32CS_SNAPMODULE | Native.TH32CS_SNAPMODULE32, pid);
            if (snap == new IntPtr(-1)) return 0;
            try
            {
                var entry = new Native.MODULEENTRY32W();
                entry.dwSize = (uint)Marshal.SizeOf(typeof(Native.MODULEENTRY32W));
                if (!Native.Module32FirstW(snap, ref entry)) return 0;
                do
                {
                    if (string.Equals(entry.szModule, moduleName, StringComparison.OrdinalIgnoreCase))
                    {
                        moduleSize = entry.modBaseSize;
                        return (ulong)entry.modBaseAddr.ToInt64();
                    }
                    entry.dwSize = (uint)Marshal.SizeOf(typeof(Native.MODULEENTRY32W));
                } while (Native.Module32NextW(snap, ref entry));
                return 0;
            }
            finally { Native.CloseHandle(snap); }
        }

        public static List<Native.MODULEENTRY32W> Modules(uint pid)
        {
            var list = new List<Native.MODULEENTRY32W>();
            IntPtr snap = Native.CreateToolhelp32Snapshot(
                Native.TH32CS_SNAPMODULE | Native.TH32CS_SNAPMODULE32, pid);
            if (snap == new IntPtr(-1)) return list;
            try
            {
                var entry = new Native.MODULEENTRY32W();
                entry.dwSize = (uint)Marshal.SizeOf(typeof(Native.MODULEENTRY32W));
                if (!Native.Module32FirstW(snap, ref entry)) return list;
                do
                {
                    list.Add(entry);
                    entry.dwSize = (uint)Marshal.SizeOf(typeof(Native.MODULEENTRY32W));
                } while (Native.Module32NextW(snap, ref entry));
            }
            finally { Native.CloseHandle(snap); }
            return list;
        }

        // SizeOfImage straight off the mapped PE header; the toolhelp base size
        // is the on-disk image which under-reports for sections aligned in memory.
        public static ulong ImageSize(IntPtr process, ulong moduleBase)
        {
            byte[] dos = Read(process, moduleBase, 64);
            if (dos == null || ReadU16(dos, 0) != 0x5A4D) return 0;
            uint e_lfanew = ReadU32(dos, 0x3C);
            byte[] nt = Read(process, moduleBase + e_lfanew, 0x108);
            if (nt == null || ReadU32(nt, 0) != 0x00004550) return 0;
            // OptionalHeader.SizeOfImage sits at +0x38 from the optional header,
            // which starts at +0x18 from the NT signature.
            return ReadU32(nt, 0x18 + 0x38);
        }

        public static byte[] Read(IntPtr process, ulong address, int count)
        {
            var buffer = new byte[count];
            IntPtr read;
            if (!Native.ReadProcessMemory(process, new IntPtr((long)address), buffer,
                                          new IntPtr(count), out read))
                return null;
            if (read.ToInt64() != count) return null;
            return buffer;
        }

        public static bool Write(IntPtr process, ulong address, byte[] data)
        {
            IntPtr written;
            if (!Native.WriteProcessMemory(process, new IntPtr((long)address), data,
                                           new IntPtr(data.Length), out written))
                return false;
            return written.ToInt64() == data.Length;
        }

        public static ushort ReadU16(byte[] b, int o)
        {
            return (ushort)(b[o] | (b[o + 1] << 8));
        }

        public static uint ReadU32(byte[] b, int o)
        {
            return (uint)(b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24));
        }

        public static ulong ReadU64(byte[] b, int o)
        {
            return (ulong)ReadU32(b, o) | ((ulong)ReadU32(b, o + 4) << 32);
        }
    }

    // -----------------------------------------------------------------------
    //  signature scan
    // -----------------------------------------------------------------------
    internal sealed class Sig
    {
        public byte[] Value;
        public bool[] IsFixed;

        public static Sig Parse(string text)
        {
            string[] parts = text.Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
            var sig = new Sig();
            sig.Value = new byte[parts.Length];
            sig.IsFixed = new bool[parts.Length];
            for (int i = 0; i < parts.Length; i++)
            {
                if (parts[i] == "??" || parts[i] == "?")
                {
                    sig.Value[i] = 0;
                    sig.IsFixed[i] = false;
                }
                else
                {
                    sig.Value[i] = byte.Parse(parts[i], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                    sig.IsFixed[i] = true;
                }
            }
            return sig;
        }

        public int Length { get { return Value.Length; } }
    }

    internal static class Scanner
    {
        // Read-only page walk. Skips uncommitted and guarded regions instead of
        // faulting the whole scan on the first hole.
        public static ulong Scan(IntPtr process, ulong start, ulong size, Sig sig)
        {
            ulong end = start + size;
            ulong cursor = start;
            byte[] buffer = null;

            while (cursor < end)
            {
                Native.MEMORY_BASIC_INFORMATION64 info;
                IntPtr q = Native.VirtualQueryEx(process, new IntPtr((long)cursor), out info,
                                                 new IntPtr(Marshal.SizeOf(typeof(Native.MEMORY_BASIC_INFORMATION64))));
                if (q == IntPtr.Zero) break;

                ulong regionBase = info.BaseAddress;
                ulong regionEnd = regionBase + info.RegionSize;
                bool readable = info.State == Native.MEM_COMMIT
                                && (info.Protect & (Native.PAGE_NOACCESS | Native.PAGE_GUARD)) == 0;

                if (readable)
                {
                    ulong chunkStart = cursor > regionBase ? cursor : regionBase;
                    ulong chunkEnd = end < regionEnd ? end : regionEnd;
                    int chunkSize = (int)(chunkEnd - chunkStart);

                    if (chunkSize > 0 && (long)chunkSize <= int.MaxValue)
                    {
                        buffer = Proc.Read(process, chunkStart, chunkSize);
                        if (buffer != null && buffer.Length >= sig.Length)
                        {
                            int limit = buffer.Length - sig.Length;
                            for (int i = 0; i <= limit; i++)
                            {
                                bool hit = true;
                                for (int j = 0; j < sig.Length; j++)
                                {
                                    if (!sig.IsFixed[j]) continue;
                                    if (buffer[i + j] != sig.Value[j]) { hit = false; break; }
                                }
                                if (hit) return chunkStart + (ulong)i;
                            }
                        }
                    }
                }

                if (regionEnd <= cursor) break;
                cursor = regionEnd;
            }
            return 0;
        }

        public static List<ulong> ScanAll(IntPtr process, ulong start, ulong size, Sig sig, int max)
        {
            var hits = new List<ulong>();
            ulong end = start + size;
            ulong cursor = start;

            while (cursor < end && hits.Count < max)
            {
                Native.MEMORY_BASIC_INFORMATION64 info;
                IntPtr q = Native.VirtualQueryEx(process, new IntPtr((long)cursor), out info,
                                                 new IntPtr(Marshal.SizeOf(typeof(Native.MEMORY_BASIC_INFORMATION64))));
                if (q == IntPtr.Zero) break;

                ulong regionBase = info.BaseAddress;
                ulong regionEnd = regionBase + info.RegionSize;
                bool readable = info.State == Native.MEM_COMMIT
                                && (info.Protect & (Native.PAGE_NOACCESS | Native.PAGE_GUARD)) == 0;

                if (readable)
                {
                    ulong chunkStart = cursor > regionBase ? cursor : regionBase;
                    ulong chunkEnd = end < regionEnd ? end : regionEnd;
                    int chunkSize = (int)(chunkEnd - chunkStart);
                    if (chunkSize > 0)
                    {
                        byte[] buffer = Proc.Read(process, chunkStart, chunkSize);
                        if (buffer != null && buffer.Length >= sig.Length)
                        {
                            int limit = buffer.Length - sig.Length;
                            for (int i = 0; i <= limit; i++)
                            {
                                bool hit = true;
                                for (int j = 0; j < sig.Length; j++)
                                {
                                    if (!sig.IsFixed[j]) continue;
                                    if (buffer[i + j] != sig.Value[j]) { hit = false; break; }
                                }
                                if (hit)
                                {
                                    hits.Add(chunkStart + (ulong)i);
                                    if (hits.Count >= max) break;
                                }
                            }
                        }
                    }
                }

                if (regionEnd <= cursor) break;
                cursor = regionEnd;
            }
            return hits;
        }
    }

    // -----------------------------------------------------------------------
    //  shellcode buffer
    // -----------------------------------------------------------------------
    internal sealed class Code
    {
        private readonly List<byte> _bytes = new List<byte>();

        public int Length { get { return _bytes.Count; } }

        public void E(params byte[] chunk)
        {
            for (int i = 0; i < chunk.Length; i++) _bytes.Add(chunk[i]);
        }

        public void U32(uint v)
        {
            _bytes.Add((byte)(v & 0xFF));
            _bytes.Add((byte)((v >> 8) & 0xFF));
            _bytes.Add((byte)((v >> 16) & 0xFF));
            _bytes.Add((byte)((v >> 24) & 0xFF));
        }

        public void U64(ulong v)
        {
            for (int i = 0; i < 8; i++) _bytes.Add((byte)((v >> (i * 8)) & 0xFF));
        }

        public void Set8(int position, byte v) { _bytes[position] = v; }

        public void Set32(int position, int v)
        {
            for (int i = 0; i < 4; i++) _bytes[position + i] = (byte)((v >> (i * 8)) & 0xFF);
        }

        // rel32 from the byte after an opcode that ends at tailPosition.
        public void FixRel32(int opcodePosition)
        {
            int delta = opcodePosition - (Length + 4);
            U32(0);
            Set32(Length - 4, delta);
        }

        public byte[] ToArray() { return _bytes.ToArray(); }
    }

    // -----------------------------------------------------------------------
    //  shellcodes
    // -----------------------------------------------------------------------
    internal static class Payload
    {
        private const ulong Gamma = 0x9E3779B97F4A7C15UL;
        private const ulong Mul1 = 0xBF58476D1CE4E5B9UL;
        private const ulong Mul2 = 0x94D049BB133111EBUL;

        // SplitMix64 finishing on the state in r10, result in rax/rcx.
        private static void SplitMix(Code c)
        {
            c.E(0x48, 0xBA); c.U64(Gamma);      // mov rdx, gamma
            c.E(0x49, 0x01, 0xD2);              // add r10, rdx
            c.E(0x4C, 0x89, 0xD0);              // mov rax, r10
            c.E(0x48, 0x89, 0xC2);              // mov rdx, rax
            c.E(0x48, 0xC1, 0xEA, 0x1E);        // shr rdx, 30
            c.E(0x48, 0x31, 0xD0);              // xor rax, rdx
            c.E(0x48, 0xBA); c.U64(Mul1);       // mov rdx, mul1
            c.E(0x48, 0x0F, 0xAF, 0xC2);        // imul rax, rdx
            c.E(0x48, 0x89, 0xC2);
            c.E(0x48, 0xC1, 0xEA, 0x1B);        // shr rdx, 27
            c.E(0x48, 0x31, 0xD0);
            c.E(0x48, 0xBA); c.U64(Mul2);
            c.E(0x48, 0x0F, 0xAF, 0xC2);
            c.E(0x48, 0x89, 0xC2);
            c.E(0x48, 0xC1, 0xEA, 0x1F);        // shr rdx, 31
            c.E(0x48, 0x31, 0xD0);
        }

        // Clip a length so a malformed std::wstring header cannot run off.
        // Expects the length in the register named by lenReg already.
        private static void ClipWideLength(Code c)
        {
            c.E(0x49, 0x83, 0xF8, 0x3F);        // cmp r8, 0x3F
            c.E(0x76, 0x07);                    // jbe +7
            c.E(0x49, 0xC7, 0xC0, 0x3F, 0x00, 0x00, 0x00);
        }

        // Pick the buffer for an msvc std::wstring at r11: inline when the
        // capacity is below 8 wchars, heap pointer otherwise.
        private static void ResolveWideBuffer(Code c)
        {
            c.E(0x49, 0x83, 0x7B, 0x18, 0x10);  // cmp qword [r11+0x18], 0x10
            c.E(0x73, 0x05);                    // jae heap
            c.E(0x49, 0x8B, 0xC3);              // mov rax, r11
            c.E(0xEB, 0x03);                    // jmp done
            c.E(0x49, 0x8B, 0x03);              // mov rax, [r11]
        }

        // -------------------------------------------------------------------
        //  StartOptions wide strings (device_id / product_name / MACAddress)
        //  Three adjacent std::wstring fields, stride 0x20, base in rbx.
        // -------------------------------------------------------------------
        public static byte[] StartOptionsHook(byte[] stolen, ulong iatSlot,
                                              ulong returnAddress, ulong counterSlot)
        {
            var c = new Code();

            c.E(0x50); c.E(0x53); c.E(0x51); c.E(0x52); c.E(0x55);
            c.E(0x41, 0x52); c.E(0x41, 0x53); c.E(0x41, 0x54);
            c.E(0x41, 0x55); c.E(0x41, 0x56);

            // seed = (rdtsc ^ peb ^ rsp ^ atomic counter) + gamma
            c.E(0x0F, 0x31);                            // rdtsc
            c.E(0x48, 0xC1, 0xE2, 0x20);                // shl rdx, 32
            c.E(0x48, 0x09, 0xD0);                      // or rax, rdx
            c.E(0x65, 0x48, 0x8B, 0x0C, 0x25, 0x60, 0x00, 0x00, 0x00);  // mov rcx, gs:[0x60]
            c.E(0x48, 0x31, 0xC8);                      // xor rax, rcx
            c.E(0x48, 0x31, 0xE0);                      // xor rax, rsp
            c.E(0xB9, 0x01, 0x00, 0x00, 0x00);          // mov ecx, 1
            c.E(0x48, 0xBA); c.U64(counterSlot);        // mov rdx, counterSlot
            c.E(0xF0, 0x48, 0x0F, 0xC1, 0x0A);          // lock xadd [rdx], rcx
            c.E(0x48, 0x31, 0xC8);                      // xor rax, rcx
            c.E(0x48, 0xBA); c.U64(Gamma);
            c.E(0x48, 0x01, 0xD0);                      // add rax, rdx
            c.E(0x49, 0x89, 0xC2);                      // mov r10, rax

            c.E(0x49, 0x89, 0xDB);                      // mov r11, rbx
            c.E(0x41, 0xBC, 0x03, 0x00, 0x00, 0x00);    // mov r12d, 3

            int outer = c.Length;

            c.E(0x49, 0x8B, 0x4B, 0x18);                // mov rcx, [r11+0x18]
            c.E(0x48, 0x83, 0xF9, 0x3F);                // cmp rcx, 0x3F
            c.E(0x76, 0x05);                            // jbe +5
            c.E(0xB9, 0x3F, 0x00, 0x00, 0x00);          // mov ecx, 0x3F

            c.E(0x48, 0x83, 0xF9, 0x08);                // cmp rcx, 8
            c.E(0x72, 0x05);                            // jb inline
            c.E(0x4D, 0x8B, 0x33);                      // mov r14, [r11]
            c.E(0xEB, 0x03);                            // jmp +3
            c.E(0x4D, 0x89, 0xDE);                      // mov r14, r11
            c.E(0x49, 0x89, 0xCD);                      // mov r13, rcx
            c.E(0x4D, 0x85, 0xED);                      // test r13, r13

            // rel32: the field body is wider than a rel8 can reach.
            int jzSkip = c.Length;
            c.E(0x0F, 0x84);
            c.U32(0);

            c.E(0x31, 0xED);                            // xor ebp, ebp

            int hexLoop = c.Length;

            c.E(0x85, 0xED);                            // test ebp, ebp
            int jnzHave = c.Length;
            c.E(0x75, 0x00);

            SplitMix(c);
            c.E(0x48, 0x89, 0xC3);                      // mov rbx, rax
            c.E(0xBD, 0x10, 0x00, 0x00, 0x00);          // mov ebp, 16

            int haveNibble = c.Length;
            c.Set8(jnzHave + 1, (byte)(sbyte)(haveNibble - (jnzHave + 2)));

            c.E(0x89, 0xD8);                            // mov eax, ebx
            c.E(0x83, 0xE0, 0x0F);                      // and eax, 0xF
            c.E(0x3C, 0x0A);                            // cmp al, 10
            int jbDigit = c.Length;
            c.E(0x72, 0x00);                            // jb digit
            c.E(0x04, 0x57);                            // add al, 'a'-10
            int jmpWrite = c.Length;
            c.E(0xEB, 0x00);
            int digit = c.Length;
            c.E(0x04, 0x30);                            // add al, '0'
            int writeChar = c.Length;
            c.Set8(jbDigit + 1, (byte)(sbyte)(digit - (jbDigit + 2)));
            c.Set8(jmpWrite + 1, (byte)(sbyte)(writeChar - (jmpWrite + 2)));

            c.E(0x66, 0x41, 0x89, 0x06);                // mov [r14], ax
            c.E(0x49, 0x83, 0xC6, 0x02);                // add r14, 2
            c.E(0x48, 0xC1, 0xEB, 0x04);                // shr rbx, 4
            c.E(0xFF, 0xCD);                            // dec ebp
            c.E(0x49, 0xFF, 0xCD);                      // dec r13
            c.E(0x4D, 0x85, 0xED);                      // test r13, r13
            c.E(0x0F, 0x85);
            c.FixRel32(hexLoop);

            c.E(0x66, 0x41, 0xC7, 0x06, 0x00, 0x00);    // mov word [r14], 0
            c.E(0x49, 0x89, 0x4B, 0x10);                // mov [r11+0x10], rcx
            int jmpAfter = c.Length;
            c.E(0xEB, 0x00);

            int skipField = c.Length;
            c.Set32(jzSkip + 2, skipField - (jzSkip + 6));
            // Empty field: only zero the size. Touching [r14] here would write
            // through a buffer pointer that belongs to the previous field.
            c.E(0x49, 0xC7, 0x43, 0x10, 0x00, 0x00, 0x00, 0x00);

            int afterField = c.Length;
            c.Set8(jmpAfter + 1, (byte)(sbyte)(afterField - (jmpAfter + 2)));

            c.E(0x49, 0x83, 0xC3, 0x20);                // add r11, 0x20
            c.E(0x41, 0xFF, 0xCC);                      // dec r12d
            c.E(0x0F, 0x85);
            c.FixRel32(outer);

            c.E(0x41, 0x5E); c.E(0x41, 0x5D); c.E(0x41, 0x5C);
            c.E(0x41, 0x5B); c.E(0x41, 0x5A); c.E(0x5D);
            c.E(0x5A); c.E(0x59); c.E(0x5B); c.E(0x58);

            for (int i = 0; i < stolen.Length; i++) c.E(stolen[i]);

            c.E(0x48, 0xB8); c.U64(iatSlot);            // mov rax, iat slot
            c.E(0xFF, 0x10);                            // call [rax]

            c.E(0xFF, 0x25, 0x00, 0x00, 0x00, 0x00);
            c.U64(returnAddress);

            return c.ToArray();
        }

        // -------------------------------------------------------------------
        //  API::start / API::login_again
        //  Seven std::string hwid-ish fields hanging off r8+0x88, stride 0x20.
        // -------------------------------------------------------------------
        public static byte[] ProtobufHook(byte[] stolen, ulong returnAddress, ulong seedSlot)
        {
            var c = new Code();
            int field;

            c.E(0x51);                                  // push rcx
            c.E(0x52);                                  // push rdx
            c.E(0x41, 0x50);                            // push r8
            c.E(0x41, 0x54);                            // push r12 (write cursor)

            c.E(0x4D, 0x8B, 0xD8);                      // mov r11, r8
            c.E(0x49, 0x81, 0xC3, 0x88, 0x00, 0x00, 0x00);  // add r11, 0x88

            c.E(0x48, 0xB8); c.U64(seedSlot);           // mov rax, seedSlot
            c.E(0x4C, 0x8B, 0x10);                      // mov r10, [rax]
            c.E(0x4D, 0x85, 0xD2);                      // test r10, r10
            int jnzSeeded = c.Length;
            c.E(0x75, 0x00);

            c.E(0x50);                                  // push rax
            c.E(0x0F, 0x31);                            // rdtsc
            c.E(0x48, 0xC1, 0xE2, 0x20);
            c.E(0x48, 0x09, 0xD0);
            c.E(0x48, 0x0D, 0x01, 0x00, 0x00, 0x00);    // or rax, 1
            c.E(0x49, 0x89, 0xC2);                      // mov r10, rax
            c.E(0x58);                                  // pop rax
            c.E(0x4C, 0x89, 0x10);                      // mov [rax], r10

            int seeded = c.Length;
            c.Set8(jnzSeeded + 1, (byte)(sbyte)(seeded - (jnzSeeded + 2)));

            for (field = 0; field < 7; field++)
            {
                if (field > 0) c.E(0x49, 0x83, 0xC3, 0x20);   // add r11, 0x20

                c.E(0x4D, 0x8B, 0x43, 0x10);                  // mov r8, [r11+0x10]
                c.E(0x4D, 0x85, 0xC0);                        // test r8, r8
                int jzSkip = c.Length;
                c.E(0x0F, 0x84, 0x00, 0x00, 0x00, 0x00);

                ClipWideLength(c);
                ResolveWideBuffer(c);

                // SplitMix leaves its result in rax, so the write cursor
                // cannot live there: stage the buffer pointer in r12.
                c.E(0x49, 0x89, 0xC4);                        // mov r12, rax

                int loop = c.Length;

                SplitMix(c);

                c.E(0x41, 0x89, 0xC1);                        // mov r9d, eax
                c.E(0x41, 0x83, 0xE1, 0x0F);                  // and r9d, 0xF
                c.E(0x41, 0x83, 0xF9, 0x0A);                  // cmp r9d, 10
                c.E(0x72, 0x06);                              // jb digit
                c.E(0x41, 0x83, 0xC1, 0x57);                  // add r9d, 'a'-10
                c.E(0xEB, 0x04);
                c.E(0x41, 0x83, 0xC1, 0x30);                  // add r9d, '0'
                c.E(0x45, 0x88, 0x0C, 0x24);                  // mov [r12], r9b
                c.E(0x49, 0xFF, 0xC4);                        // inc r12
                c.E(0x49, 0xFF, 0xC8);                        // dec r8

                int loopDelta = loop - (c.Length + 2);
                if (loopDelta < -128)
                {
                    int big = loop - (c.Length + 6);
                    c.E(0x0F, 0x85);
                    c.U32(0);
                    c.Set32(c.Length - 4, big);
                }
                else
                {
                    c.E(0x75, (byte)(sbyte)loopDelta);
                }

                int skip = c.Length;
                int skipDistance = skip - (jzSkip + 6);
                c.Set32(jzSkip + 2, skipDistance);
            }

            c.E(0x41, 0x5C);                            // pop r12
            c.E(0x41, 0x58);                            // pop r8
            c.E(0x5A);                                  // pop rdx
            c.E(0x59);                                  // pop rcx

            for (int i = 0; i < stolen.Length; i++) c.E(stolen[i]);

            c.E(0xFF, 0x25, 0x00, 0x00, 0x00, 0x00);
            c.U64(returnAddress);

            return c.ToArray();
        }

        // -------------------------------------------------------------------
        //  API::get_user_hwid
        //  Returns a std::wstring* sitting at this+0x50.
        // -------------------------------------------------------------------
        public static byte[] GetterHook(ulong seedSlot)
        {
            var c = new Code();

            c.E(0x48, 0x8D, 0x41, 0x50);                // lea rax, [rcx+0x50]

            c.E(0x50); c.E(0x51); c.E(0x52);
            c.E(0x41, 0x50); c.E(0x41, 0x51);
            c.E(0x41, 0x52); c.E(0x41, 0x53);
            c.E(0x41, 0x54);                            // push r12 (write cursor)

            c.E(0x49, 0x89, 0xC3);                      // mov r11, rax

            c.E(0x48, 0xB8); c.U64(seedSlot);
            c.E(0x4C, 0x8B, 0x10);
            c.E(0x4D, 0x85, 0xD2);
            int jnzSeeded = c.Length;
            c.E(0x75, 0x00);

            c.E(0x50);
            c.E(0x0F, 0x31);
            c.E(0x48, 0xC1, 0xE2, 0x20);
            c.E(0x48, 0x09, 0xD0);
            c.E(0x48, 0x0D, 0x01, 0x00, 0x00, 0x00);
            c.E(0x49, 0x89, 0xC2);
            c.E(0x58);
            c.E(0x4C, 0x89, 0x10);

            int seeded = c.Length;
            c.Set8(jnzSeeded + 1, (byte)(sbyte)(seeded - (jnzSeeded + 2)));

            c.E(0x4D, 0x8B, 0x43, 0x10);                // mov r8, [r11+0x10]
            c.E(0x4D, 0x85, 0xC0);                      // test r8, r8
            int jzSkip = c.Length;
            c.E(0x0F, 0x84, 0x00, 0x00, 0x00, 0x00);

            ClipWideLength(c);
            ResolveWideBuffer(c);

            // SplitMix leaves its result in rax: cursor in r12, not rax.
            c.E(0x49, 0x89, 0xC4);   // mov r12, rax

            int loop = c.Length;

            SplitMix(c);

            c.E(0x41, 0x89, 0xC1);   // mov r9d, eax  (mix output lives in eax)
            c.E(0x41, 0x83, 0xE1, 0x0F);
            c.E(0x41, 0x83, 0xF9, 0x0A);
            c.E(0x72, 0x06);
            c.E(0x41, 0x83, 0xC1, 0x57);
            c.E(0xEB, 0x04);
            c.E(0x41, 0x83, 0xC1, 0x30);
            c.E(0x45, 0x88, 0x0C, 0x24);   // mov [r12], r9b
            c.E(0x49, 0xFF, 0xC4);         // inc r12
            c.E(0x49, 0xFF, 0xC8);         // dec r8

            int loopDelta = loop - (c.Length + 2);
            if (loopDelta < -128)
            {
                int big = loop - (c.Length + 6);
                c.E(0x0F, 0x85);
                c.U32(0);
                c.Set32(c.Length - 4, big);
            }
            else
            {
                c.E(0x75, (byte)(sbyte)loopDelta);
            }

            int skip = c.Length;
            c.Set32(jzSkip + 2, skip - (jzSkip + 6));

            c.E(0x41, 0x5C);   // pop r12
            c.E(0x41, 0x5B); c.E(0x41, 0x5A); c.E(0x41, 0x59);
            c.E(0x41, 0x58); c.E(0x5A); c.E(0x59); c.E(0x58);
            c.E(0xC3);

            return c.ToArray();
        }

        // -------------------------------------------------------------------
        //  LoadLibraryW/LoadLibraryExW wrapper: when the requested module
        //  matches the identity library, signal the patcher and spin on the
        //  go flag until the identity hooks are in place - the client thread
        //  can never touch libexitlag code before it is patched. Non-matching
        //  loads pass straight through untouched.
        //  win64 args: rcx = LPCWSTR filename (both loader entry points).
        // -------------------------------------------------------------------
        public static byte[] LoadLibHook(ulong realFunction, ulong nameAddress,
                                         ulong goFlag, ulong loadedFlag)
        {
            var c = new Code();

            c.E(0x53);                                      // push rbx
            c.E(0x56);                                      // push rsi
            c.E(0x48, 0x83, 0xEC, 0x28);                    // sub rsp, 0x28

            c.E(0x48, 0x89, 0xCE);                          // mov rsi, rcx (name)

            c.E(0x48, 0xB8); c.U64(realFunction);           // mov rax, real
            c.E(0xFF, 0xD0);                                // call rax

            c.E(0x48, 0x85, 0xC0);                          // test rax, rax
            int jzDone = c.Length;
            c.E(0x0F, 0x84); c.U32(0);                     // jz done (rel32)

            c.E(0x49, 0x89, 0xC3);                          // mov r11, rax (handle)
            c.E(0x48, 0xBB); c.U64(nameAddress);            // mov rbx, nameAddress

            int cmpLoop = c.Length;
            c.E(0x0F, 0xB7, 0x06);                          // movzx eax, word [rsi]
            c.E(0x0F, 0xB7, 0x13);                          // movzx edx, word [rbx]
            c.E(0x3C, 0x41);                                // cmp al, 'A'
            c.E(0x72, 0x06);                                // jb n1 (skip cmp+ja+add = 2+2+2)
            c.E(0x3C, 0x5A);                                // cmp al, 'Z'
            c.E(0x77, 0x02);                                // ja n1 (skip add = 2)
            c.E(0x04, 0x20);                                // add al, 0x20
            c.E(0x80, 0xFA, 0x41);                          // cmp dl, 'A'  (3 bytes)
            c.E(0x72, 0x08);                                // jb n2 (skip 3+2+3)
            c.E(0x80, 0xFA, 0x5A);                          // cmp dl, 'Z'
            c.E(0x77, 0x03);                                // ja n2 (skip add = 3)
            c.E(0x80, 0xC2, 0x20);                          // add dl, 0x20
            c.E(0x38, 0xD0);                                // cmp al, dl
            int jneNoMatch = c.Length; c.E(0x75, 0x00);     // jne noMatch
            c.E(0x84, 0xC0);                                // test al, al
            int jeMatch = c.Length; c.E(0x74, 0x00);        // je match (both NUL)
            c.E(0x48, 0x83, 0xC6, 0x02);                    // add rsi, 2
            c.E(0x48, 0x83, 0xC3, 0x02);                    // add rbx, 2
            int jmpCmp = c.Length; c.E(0xEB, 0x00);         // jmp cmpLoop

            int noMatch = c.Length;
            c.E(0xEB, 0x00);                                // jmp done

            int match = c.Length;
            c.E(0x48, 0xB9); c.U64(loadedFlag);            // mov rcx, loadedFlagAddr
            c.E(0x48, 0xC7, 0x01, 0x01, 0x00, 0x00, 0x00);  // mov qword [rcx], 1
            c.E(0x48, 0xB9); c.U64(goFlag);                 // mov rcx, goFlagAddr
            int spin = c.Length;
            c.E(0x48, 0x83, 0x39, 0x00);                    // cmp qword [rcx], 0
            int jnePass = c.Length; c.E(0x75, 0x00);        // jne pass
            c.E(0xF3, 0x90);                                // pause
            int jmpSpin = c.Length; c.E(0xEB, 0x00);        // jmp spin

            int pass = c.Length;
            c.E(0x48, 0x83, 0x21, 0x00);                    // and qword [rcx], 0

            int done = c.Length;
            c.E(0x4C, 0x89, 0xD8);                          // mov rax, r11 (handle)
            c.E(0x48, 0x83, 0xC4, 0x28);                    // add rsp, 0x28
            c.E(0x5E);                                      // pop rsi
            c.E(0x5B);                                      // pop rbx
            c.E(0xC3);                                      // ret

            c.Set32(jzDone + 2, done - (jzDone + 6));
            c.Set8(jneNoMatch + 1, (byte)(sbyte)(noMatch - (jneNoMatch + 2)));
            c.Set8(jeMatch + 1, (byte)(sbyte)(match - (jeMatch + 2)));
            c.Set8(jmpCmp + 1, (byte)(sbyte)(cmpLoop - (jmpCmp + 2)));
            c.Set8(noMatch + 1, (byte)(sbyte)(done - (noMatch + 2)));
            c.Set8(jnePass + 1, (byte)(sbyte)(pass - (jnePass + 2)));
            c.Set8(jmpSpin + 1, (byte)(sbyte)(spin - (jmpSpin + 2)));

            return c.ToArray();
        }

        // -------------------------------------------------------------------
        //  GetAdaptersAddresses wrapper: scramble the MAC of every adapter
        //  in the returned list before the caller sees it.
        // -------------------------------------------------------------------
        public static byte[] AdapterHook(ulong realFunction)
        {
            var c = new Code();

            c.E(0x53);                                  // push rbx
            c.E(0x56);                                  // push rsi
            c.E(0x48, 0x83, 0xEC, 0x28);                // sub rsp, 0x28

            c.E(0x49, 0x8B, 0xF1);                      // mov rsi, r9  (pAddresses)
            c.E(0x48, 0x8B, 0x44, 0x24, 0x60);          // mov rax, [rsp+0x60] (size out)
            c.E(0x48, 0x89, 0x44, 0x24, 0x20);          // mov [rsp+0x20], rax

            c.E(0x48, 0xB8); c.U64(realFunction);
            c.E(0xFF, 0xD0);                            // call rax

            c.E(0x89, 0xC3);                            // mov ebx, eax
            c.E(0x85, 0xC0);                            // test eax, eax
            c.E(0x0F, 0x85);
            int doneEarly = c.Length;                   // rel32 field position
            c.E(0x00, 0x00, 0x00, 0x00);

            c.E(0x48, 0x8B, 0xCE);                      // mov rcx, rsi

            int walk = c.Length;

            c.E(0x48, 0x85, 0xC9);                      // test rcx, rcx
            c.E(0x0F, 0x84);
            int doneJump = c.Length;                    // rel32 field position
            c.E(0x00, 0x00, 0x00, 0x00);

            c.E(0x49, 0x89, 0xCB);                      // mov r11, rcx
            c.E(0x83, 0x79, 0x5C, 0x06);                // cmp dword [rcx+0x5C], 6  (IfType)
            int jbNext = c.Length;
            c.E(0x72, 0x00);

            c.E(0x0F, 0x31);                            // rdtsc
            c.E(0x33, 0xC2);                            // xor eax, edx
            c.E(0x0D, 0x01, 0x00, 0x00, 0x00);          // or eax, 1
            c.E(0x44, 0x8B, 0xD0);                      // mov r10d, eax
            c.E(0x4C, 0x8D, 0x41, 0x4C);                // lea r8, [rcx+0x4C]  (PhysicalAddress)
            c.E(0x41, 0xB9, 0x06, 0x00, 0x00, 0x00);    // mov r9d, 6

            int macLoop = c.Length;

            c.E(0x45, 0x69, 0xD2, 0x6D, 0x4E, 0xC6, 0x41);  // imul r10d, r10d, 0x41C64E6D
            c.E(0x41, 0x81, 0xC2, 0x39, 0x30, 0x00, 0x00);  // add r10d, 0x3039
            c.E(0x41, 0x8B, 0xC2);                          // mov eax, r10d
            c.E(0xC1, 0xE8, 0x10);                          // shr eax, 16
            c.E(0x41, 0x88, 0x00);                          // mov [r8], al
            c.E(0x49, 0xFF, 0xC0);                          // inc r8
            c.E(0x41, 0xFF, 0xC9);                          // dec r9d
            c.E(0x75, (byte)(sbyte)(macLoop - (c.Length + 2)));

            c.E(0x80, 0x61, 0x4C, 0xFE);                // and byte [rcx+0x4C], 0xFE
            c.E(0x80, 0x49, 0x4C, 0x02);                // or  byte [rcx+0x4C], 0x02

            int next = c.Length;
            c.Set8(jbNext + 1, (byte)(sbyte)(next - (jbNext + 2)));

            c.E(0x49, 0x8B, 0x4B, 0x08);                // mov rcx, [r11+8]
            int walkDelta = walk - (c.Length + 5);
            c.E(0xE9);
            c.U32(0);
            c.Set32(c.Length - 4, walkDelta);

            int done = c.Length;
            c.Set32(doneEarly, done - (doneEarly + 4));
            c.Set32(doneJump, done - (doneJump + 4));

            c.E(0x89, 0xD8);                            // mov eax, ebx
            c.E(0x48, 0x83, 0xC4, 0x28);                // add rsp, 0x28
            c.E(0x5E);                                  // pop rsi
            c.E(0x5B);                                  // pop rbx
            c.E(0xC3);                                  // ret

            return c.ToArray();
        }
    }

    // -----------------------------------------------------------------------
    //  PE import walk on a remote module
    // -----------------------------------------------------------------------
    internal static class Imports
    {
        public static ulong FindSlot(IntPtr process, ulong moduleBase,
                                     string targetDll, string targetFunction)
        {
            byte[] dos = Proc.Read(process, moduleBase, 64);
            if (dos == null || Proc.ReadU16(dos, 0) != 0x5A4D) return 0;

            uint e_lfanew = Proc.ReadU32(dos, 0x3C);
            byte[] nt = Proc.Read(process, moduleBase + e_lfanew, 0x108 + 16 * 8);
            if (nt == null || Proc.ReadU32(nt, 0) != 0x00004550) return 0;

            // DataDirectory starts at optional header + 0x70 on PE32+.
            uint importRva = Proc.ReadU32(nt, 0x18 + 0x70 + 8 * 1);
            uint importSize = Proc.ReadU32(nt, 0x18 + 0x70 + 8 * 1 + 4);
            if (importRva == 0 || importSize == 0) return 0;

            ulong descriptor = moduleBase + importRva;
            for (int guard = 0; guard < 256; guard++)
            {
                byte[] desc = Proc.Read(process, descriptor, 20);
                if (desc == null) break;
                if (Proc.ReadU32(desc, 12) == 0 && Proc.ReadU32(desc, 0) == 0) break;

                uint nameRva = Proc.ReadU32(desc, 12);
                uint originalFirstThunk = Proc.ReadU32(desc, 0);
                uint firstThunk = Proc.ReadU32(desc, 16);
                if (nameRva == 0) break;

                byte[] nameBytes = Proc.Read(process, moduleBase + nameRva, 256);
                if (nameBytes == null) break;
                string dll = CString(nameBytes);
                if (dll.Length == 0) break;

                if (string.Equals(dll, targetDll, StringComparison.OrdinalIgnoreCase))
                {
                    for (int index = 0; index < 4096; index++)
                    {
                        byte[] thunk = Proc.Read(process, moduleBase + originalFirstThunk + (ulong)(index * 8), 8);
                        if (thunk == null) break;
                        ulong value = Proc.ReadU64(thunk, 0);
                        if (value == 0) break;
                        if ((value & 0x8000000000000000UL) != 0) continue;   // by ordinal

                        byte[] funcBytes = Proc.Read(process, moduleBase + (value & 0x7FFFFFFF) + 2, 256);
                        if (funcBytes == null) continue;
                        string func = CString(funcBytes);
                        if (string.Equals(func, targetFunction, StringComparison.Ordinal))
                            return moduleBase + firstThunk + (ulong)(index * 8);
                    }
                    return 0;
                }

                descriptor += 20;
            }
            return 0;
        }

        private static string CString(byte[] buffer)
        {
            int length = 0;
            while (length < buffer.Length && buffer[length] != 0) length++;
            return Encoding.ASCII.GetString(buffer, 0, length);
        }
    }

    // -----------------------------------------------------------------------
    //  patcher
    // -----------------------------------------------------------------------
    internal sealed class Report
    {
        public bool StartOptions;
        public bool Adapters;
        public bool AdaptersQt;
        public bool Concurrency;
        public int ProtocolHooks;
        public uint ConcurrencyValue;
        public int WatchLoaders;      // LoadLibraryW/ExW IAT hooks armed
        public ulong TrampolineBase;
        public ulong SeedSlot;
        public ulong MailboxBase;     // goFlag(+0) / loadedFlag(+8) / name(+0x10)
    }

    internal static class Patcher
    {
        public const string ExitLagExe = "ExitLag.exe";
        public const string LibModule = "libexitlag.dll";

        public static Report Run(IntPtr process, uint pid, Options options)
        {
            var report = new Report();

            Log.Step("Resolving modules");
            uint exeSizeOnDisk;
            ulong exeBase = Proc.ModuleBase(pid, ExitLagExe, out exeSizeOnDisk);
            if (exeBase == 0)
            {
                Log.Fail("ExitLag.exe is not mapped in this process.");
                return report;
            }
            ulong exeSize = Proc.ImageSize(process, exeBase);
            if (exeSize == 0) exeSize = exeSizeOnDisk;
            if (exeSize == 0) exeSize = 0x08000000;
            Log.Hex("ExitLag.exe base", exeBase);
            Log.Hex("ExitLag.exe size", exeSize);

            Log.Step("Allocating trampoline");
            IntPtr trampoline = Native.VirtualAllocEx(process, IntPtr.Zero, new IntPtr(0x4000),
                Native.MEM_COMMIT | Native.MEM_RESERVE, Native.PAGE_EXECUTE_READWRITE);
            if (trampoline == IntPtr.Zero)
            {
                Log.Fail("VirtualAllocEx failed: " + Marshal.GetLastWin32Error());
                return report;
            }
            ulong trampolineBase = (ulong)trampoline.ToInt64();
            Log.Hex("trampoline", trampolineBase);

            // +0 counter for the StartOptions hook, +8 shared per-launch seed.
            ulong counterSlot = trampolineBase;
            ulong seedSlot = trampolineBase + 8;
            int offset = 16;

            var seedBytes = new byte[8];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(seedBytes);
            ulong seed = BitConverter.ToUInt64(seedBytes, 0) | 1;
            if (!Proc.Write(process, seedSlot, BitConverter.GetBytes(seed)))
            {
                Log.Fail("Failed to seed the trampoline.");
                Native.VirtualFreeEx(process, trampoline, IntPtr.Zero, Native.MEM_RELEASE);
                return report;
            }

            try
            {
                report.StartOptions = InstallStartOptionsHook(process, exeBase, exeSize,
                    trampolineBase, ref offset, counterSlot);
                report.Adapters = InstallAdapterHook(process, exeBase, "IPHLPAPI.DLL",
                    trampolineBase, ref offset);
                if (!report.Adapters)
                {
                    report.Adapters = InstallAdapterHook(process, exeBase, "iphlpapi.dll",
                        trampolineBase, ref offset);
                }

                uint qtSize;
                ulong qtBase = Proc.ModuleBase(pid, "Qt6Network.dll", out qtSize);
                if (qtBase != 0)
                {
                    report.AdaptersQt = InstallAdapterHook(process, qtBase, "IPHLPAPI.DLL",
                        trampolineBase, ref offset)
                        || InstallAdapterHook(process, qtBase, "iphlpapi.dll",
                        trampolineBase, ref offset);
                }

                report.Concurrency = InstallConcurrencyPatch(process, pid, exeBase, out report.ConcurrencyValue);
                report.ProtocolHooks = InstallProtocolHooks(process, pid, trampolineBase,
                    ref offset, seedSlot, options);

                if (report.ProtocolHooks == 0)
                {
                    // libexitlag.dll is lazy-loaded at login time on the
                    // current client. Arm a loader hook so the identity
                    // patches go in the instant it lands.
                    ulong mailbox;
                    report.WatchLoaders = InstallLoadLibWatch(process, pid, trampolineBase,
                        ref offset, options, out mailbox);
                    report.MailboxBase = mailbox;
                }
                report.TrampolineBase = trampolineBase;
                report.SeedSlot = seedSlot;
            }
            finally
            {
                // The trampoline has to stay mapped: hooked code jumps into it for
                // the whole life of the process.
            }

            return report;
        }

        // -------------------------------------------------------------------

        private static bool InstallStartOptionsHook(IntPtr process, ulong moduleBase,
            ulong moduleSize, ulong trampolineBase, ref int offset, ulong counterSlot)
        {
            Log.Step("Inline hook: StartOptions id strings");

            string[] patterns = new string[]
            {
                "48 8B D3 48 8D 4D 27 FF 15 ?? ?? ?? ?? 90 48 8B D0 48 8D 4D CF FF 15 ?? ?? ?? ?? 90",
                "48 8B D3 48 8D 4D ?? FF 15 ?? ?? ?? ?? 90",
                "48 8B D3 48 8D ?? ?? FF 15 ?? ?? ?? ?? 90"
            };

            ulong site = 0;
            int matched = -1;
            for (int i = 0; i < patterns.Length; i++)
            {
                site = Scanner.Scan(process, moduleBase, moduleSize, Sig.Parse(patterns[i]));
                if (site != 0) { matched = i; break; }
                Log.Dbgr(string.Format("pattern P{0} no match", i));
            }

            if (site == 0)
            {
                Log.Warn("No StartOptions call site matched - binary moved.");
                Log.Info("Run -verify to dump the current call-site list, or -dump for IDA.");
                return false;
            }

            Log.Ok(string.Format("pattern P{0} matched at 0x{1:X}", matched, site));
            Log.Hex("site RVA", site - moduleBase);

            const int stolenLength = 7;
            byte[] stolen = Proc.Read(process, site, stolenLength);
            if (stolen == null)
            {
                Log.Fail("Failed to read the hook site.");
                return false;
            }

            byte[] displacement = Proc.Read(process, site + 9, 4);
            if (displacement == null)
            {
                Log.Fail("Failed to read the fromStdWString displacement.");
                return false;
            }
            int disp = (int)Proc.ReadU32(displacement, 0);
            ulong iatSlot = site + 13 + (ulong)(long)disp;
            ulong returnAddress = site + 14;      // pattern keeps a 0x90 at +13
            Log.Hex("fromStdWString slot", iatSlot);

            byte[] code = Payload.StartOptionsHook(stolen, iatSlot, returnAddress, counterSlot);
            ulong codeAddress = trampolineBase + (ulong)offset;
            if (!Proc.Write(process, codeAddress, code))
            {
                Log.Fail("Failed to write the hook body.");
                return false;
            }
            offset += code.Length;
            offset = (offset + 15) & ~15;

            return HookJump(process, site, codeAddress, 14);
        }

        private static bool InstallAdapterHook(IntPtr process, ulong moduleBase,
            string dllName, ulong trampolineBase, ref int offset)
        {
            Log.Step("IAT hook: GetAdaptersAddresses in " + dllName + " imports");

            ulong slot = Imports.FindSlot(process, moduleBase, dllName, "GetAdaptersAddresses");
            if (slot == 0)
            {
                Log.Dbgr("no such import in " + dllName);
                return false;
            }
            Log.Hex("IAT slot", slot);

            byte[] current = Proc.Read(process, slot, 8);
            if (current == null) { Log.Fail("Failed to read the IAT slot."); return false; }
            ulong realFunction = Proc.ReadU64(current, 0);
            Log.Hex("real function", realFunction);

            byte[] code = Payload.AdapterHook(realFunction);
            ulong codeAddress = trampolineBase + (ulong)offset;
            if (!Proc.Write(process, codeAddress, code))
            {
                Log.Fail("Failed to write the adapter wrapper.");
                return false;
            }
            offset += code.Length;
            offset = (offset + 15) & ~15;
            Log.Hex("wrapper", codeAddress);

            uint old;
            if (!Native.VirtualProtectEx(process, new IntPtr((long)slot), new IntPtr(8),
                Native.PAGE_READWRITE, out old))
            {
                Log.Fail("VirtualProtectEx failed on the IAT slot.");
                return false;
            }

            bool ok = Proc.Write(process, slot, BitConverter.GetBytes(codeAddress));
            uint ignored;
            Native.VirtualProtectEx(process, new IntPtr((long)slot), new IntPtr(8), old, out ignored);

            if (ok) Log.Ok("adapter MAC spoof armed");
            else Log.Fail("Failed to patch the IAT slot.");
            return ok;
        }

        private static bool InstallConcurrencyPatch(IntPtr process, uint pid, ulong moduleBase,
            out uint value)
        {
            value = 0;
            Log.Step("Patch: hardware concurrency");

            ulong slot = Imports.FindSlot(process, moduleBase, "MSVCP140.dll", "_Thrd_hardware_concurrency");
            if (slot == 0)
                slot = Imports.FindSlot(process, moduleBase, "msvcp140.dll", "_Thrd_hardware_concurrency");
            if (slot == 0)
            {
                // The current client does not import it in the exe: walk every
                // loaded module and take the first import that resolves to the
                // same ucrt function.
                foreach (Native.MODULEENTRY32W m in Proc.Modules(pid))
                {
                    if (string.Equals(m.szModule, ExitLagExe, StringComparison.OrdinalIgnoreCase)) continue;
                    ulong other = (ulong)m.modBaseAddr.ToInt64();
                    slot = Imports.FindSlot(process, other, "MSVCP140.dll", "_Thrd_hardware_concurrency");
                    if (slot == 0)
                        slot = Imports.FindSlot(process, other, "msvcp140.dll", "_Thrd_hardware_concurrency");
                    if (slot != 0)
                    {
                        Log.Info("resolved via " + m.szModule);
                        break;
                    }
                }
            }
            if (slot == 0)
            {
                Log.Warn("_Thrd_hardware_concurrency not imported anywhere - skipped.");
                return false;
            }

            byte[] current = Proc.Read(process, slot, 8);
            if (current == null) { Log.Warn("IAT read failed."); return false; }
            ulong target = Proc.ReadU64(current, 0);
            if (target == 0) { Log.Warn("IAT slot is empty."); return false; }

            uint[] plausible = new uint[] { 4, 6, 8, 12, 16 };
            var pick = new byte[4];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(pick);
            value = plausible[BitConverter.ToUInt32(pick, 0) % (uint)plausible.Length];

            byte[] stub = new byte[] { 0xB8, 0, 0, 0, 0, 0xC3 };   // mov eax, n ; ret
            Array.Copy(BitConverter.GetBytes(value), 0, stub, 1, 4);

            uint old;
            if (!Native.VirtualProtectEx(process, new IntPtr((long)target), new IntPtr(stub.Length),
                Native.PAGE_EXECUTE_READWRITE, out old))
            {
                Log.Warn("VirtualProtectEx failed for the concurrency stub.");
                return false;
            }

            bool ok = Proc.Write(process, target, stub);
            uint ignored;
            Native.VirtualProtectEx(process, new IntPtr((long)target), new IntPtr(stub.Length), old, out ignored);

            if (ok)
            {
                Native.FlushInstructionCache(process, new IntPtr((long)target), new IntPtr(stub.Length));
                Log.Ok("concurrency reports " + value + " threads");
            }
            else Log.Warn("Failed to patch the concurrency stub.");
            return ok;
        }

        private static int InstallProtocolHooks(IntPtr process, uint pid, ulong trampolineBase,
            ref int offset, ulong seedSlot, Options options)
        {
            Log.Step("Inline hooks: libexitlag identity entry points");

            // No wait loop: the current client lazy-loads libexitlag.dll at
            // login time. If it is not mapped yet the caller arms the
            // LoadLibrary watch, which lands the hooks the moment it loads.
            uint libSize;
            ulong libBase = Proc.ModuleBase(pid, options.LibModule, out libSize);
            if (libBase == 0) return 0;
            return ArmIdentityAt(process, pid, trampolineBase, ref offset, seedSlot, options, libBase);
        }

        // Installs the three identity hooks against a libexitlag image that
        // is already mapped (either present at launch, or caught by the
        // lazy-load watch). Prologue checks fail safe on stale RVAs.
        private static int ArmIdentityAt(IntPtr process, uint pid, ulong trampolineBase,
            ref int offset, ulong seedSlot, Options options, ulong libBase)
        {
            Log.Hex("libexitlag base", libBase);

            ulong libImage = Proc.ImageSize(process, libBase);
            if (libImage == 0) libImage = 0x04000000;

            byte[] expectedPrologue = new byte[]
            {
                0x48, 0x89, 0x5C, 0x24, 0x08,
                0x48, 0x89, 0x6C, 0x24, 0x18,
                0x48, 0x89, 0x74, 0x24, 0x20
            };

            var names = new string[] { "API::start", "API::login_again" };
            var rvas = new ulong[] { options.RvaStart, options.RvaLogin };
            int installed = 0;

            for (int i = 0; i < names.Length; i++)
            {
                ulong site = libBase + rvas[i];
                Log.Hex(names[i] + " @", site);

                byte[] prologue = Proc.Read(process, site, 20);
                if (prologue == null)
                {
                    Log.Fail("cannot read " + names[i]);
                    continue;
                }
                bool match = true;
                for (int j = 0; j < expectedPrologue.Length; j++)
                {
                    if (prologue[j] != expectedPrologue[j]) { match = false; break; }
                }
                if (!match)
                {
                    Log.Warn(names[i] + " prologue changed - RVA stale, not patching.");
                    Log.Info("re-derive with -dump, or pass -rva <start>,<login>,<getter>");
                    continue;
                }

                byte[] code = Payload.ProtobufHook(prologue, site + 20, seedSlot);
                ulong codeAddress = trampolineBase + (ulong)offset;
                if (!Proc.Write(process, codeAddress, code))
                {
                    Log.Fail("failed to write the hook body for " + names[i]);
                    continue;
                }
                offset += code.Length;
                offset = (offset + 15) & ~15;

                if (HookJump(process, site, codeAddress, 20))
                {
                    installed++;
                    Log.Ok(names[i] + " hooked");
                }
            }

            ulong getter = libBase + options.RvaGetter;
            Log.Hex("API::get_user_hwid @", getter);
            if (!GetterPatchSafe(process, getter))
            {
                Log.Warn("get_user_hwid window is not safely patchable - skipped.");
            }
            else
            {
                byte[] code = Payload.GetterHook(seedSlot);
                ulong codeAddress = trampolineBase + (ulong)offset;
                if (Proc.Write(process, codeAddress, code))
                {
                    offset += code.Length;
                    offset = (offset + 15) & ~15;
                    if (HookJump(process, getter, codeAddress, 14))
                    {
                        installed++;
                        Log.Ok("API::get_user_hwid hooked");
                    }
                }
            }

            if (installed == 0)
            {
                Log.Warn("no libexitlag entry point was patched.");
                Log.Info("the identity wipe alone still forces a fresh install id.");
            }
            return installed;
        }

        // -------------------------------------------------------------------
        //  lazy-load watch
        // -------------------------------------------------------------------
        // The mailbox is carved from trampoline space AFTER every emitted
        // hook body - it must never overlap code, or writing the name or
        // the flags would corrupt a trampoline mid-flight. Layout inside
        // the mailbox: +0x00 goFlag (patcher releases the client thread),
        // +0x08 loadedFlag (wrapper signals a matching module landed),
        // +0x10 the UTF-16 module name to match.
        private static int InstallLoadLibWatch(IntPtr process, uint pid, ulong trampolineBase,
            ref int offset, Options options, out ulong mailboxBase)
        {
            Log.Step("Lazy-load watch: LoadLibraryW/LoadLibraryExW");

            string[] loaders = new string[] { "LoadLibraryExW", "LoadLibraryW" };

            // 1. collect every slot first so the mailbox can be placed past
            //    all wrapper emissions before any address gets baked in.
            var targets = new List<ulong>();
            var reals = new List<ulong>();
            var labels = new List<string>();
            foreach (Native.MODULEENTRY32W m in Proc.Modules(pid))
            {
                bool isExe = string.Equals(m.szModule, ExitLagExe, StringComparison.OrdinalIgnoreCase);
                bool isQtCore = m.szModule != null &&
                                m.szModule.StartsWith("Qt", StringComparison.OrdinalIgnoreCase) &&
                                m.szModule.EndsWith("core.dll", StringComparison.OrdinalIgnoreCase);
                if (!isExe && !isQtCore) continue;

                ulong moduleBase = (ulong)m.modBaseAddr.ToInt64();
                foreach (string fn in loaders)
                {
                    ulong slot = Imports.FindSlot(process, moduleBase, "KERNEL32.dll", fn);
                    if (slot == 0) slot = Imports.FindSlot(process, moduleBase, "kernel32.dll", fn);
                    if (slot == 0) continue;

                    byte[] current = Proc.Read(process, slot, 8);
                    if (current == null) continue;
                    ulong realFunction = Proc.ReadU64(current, 0);
                    if (realFunction == 0) continue;

                    targets.Add(slot);
                    reals.Add(realFunction);
                    labels.Add(fn + " in " + m.szModule);
                }
            }

            if (targets.Count == 0)
            {
                mailboxBase = 0;
                Log.Warn("no LoadLibraryW/ExW import found to hook.");
                return 0;
            }

            // 2. mailbox sits past the wrappers (each wrapper is < 0x100
            //    bytes; reserve generously so the name write stays inside).
            int wrapperRoom = targets.Count * 0x100;
            ulong mailbox = trampolineBase + (ulong)(((offset + wrapperRoom + 15) & ~15) + 0x100);
            mailboxBase = mailbox;
            ulong goFlag = mailbox;
            ulong loadedFlag = mailbox + 8;
            ulong nameAddress = mailbox + 0x10;

            Proc.Write(process, goFlag, new byte[8]);
            Proc.Write(process, loadedFlag, new byte[8]);
            Proc.Write(process, nameAddress, Encoding.Unicode.GetBytes(options.LibModule + "\0"));

            // 3. emit one wrapper per slot, each baking the real function
            //    it captured plus the shared mailbox addresses.
            int armed = 0;
            for (int i = 0; i < targets.Count; i++)
            {
                byte[] wrapper = Payload.LoadLibHook(reals[i], nameAddress, goFlag, loadedFlag);
                ulong wrapperAddress = trampolineBase + (ulong)offset;
                if (!Proc.Write(process, wrapperAddress, wrapper)) continue;
                offset += wrapper.Length;
                offset = (offset + 15) & ~15;

                uint old;
                if (!Native.VirtualProtectEx(process, new IntPtr((long)targets[i]), new IntPtr(8),
                    Native.PAGE_READWRITE, out old)) continue;
                bool ok = Proc.Write(process, targets[i], BitConverter.GetBytes(wrapperAddress));
                uint ignored;
                Native.VirtualProtectEx(process, new IntPtr((long)targets[i]), new IntPtr(8), old, out ignored);

                if (ok)
                {
                    armed++;
                    Log.Ok(labels[i] + " armed");
                }
            }

            if (armed == 0) Log.Warn("no LoadLibraryW/ExW wrapper could be written.");
            return armed;
        }

        // Blocks while the client is at its login screen. The moment the
        // client thread loads the identity library, the wrapper spins on
        // goFlag, this loop lands the identity hooks, then releases it -
        // zero race between the load and the patch.
        public static void WatchAndArmIdentity(IntPtr process, uint pid, Report report, Options options)
        {
            Log.Info(options.LibModule + " is not loaded yet - LOG IN NOW.");
            Log.Info("the identity hooks arm the instant the client loads it;");
            Log.Info("this window stays open and keeps watching - close it when done.");

            ulong trampolineBase = report.TrampolineBase;
            ulong goFlag = report.MailboxBase;
            ulong loadedFlag = report.MailboxBase + 8;
            // Identity trampolines emit past the mailbox (flags + name live
            // there); starting inside or before it would smash the handshake.
            int offset = (int)(report.MailboxBase - trampolineBase) + 0x100;
            string reported = null;
            int tick = 0;

            for (; ; )
            {
                System.Threading.Thread.Sleep(25);

                byte[] box = Proc.Read(process, loadedFlag, 8);
                if (box == null || Proc.ReadU64(box, 0) == 0)
                {
                    // Every few seconds: wildcard watch for a renamed identity
                    // library, so a client update degrades loudly, not silently.
                    if (++tick % 160 == 0)
                    {
                        foreach (Native.MODULEENTRY32W m in Proc.Modules(pid))
                        {
                            string n = m.szModule;
                            if (n == null) continue;
                            if (!n.ToLowerInvariant().Contains("exitlag")) continue;
                            if (string.Equals(n, ExitLagExe, StringComparison.OrdinalIgnoreCase)) continue;
                            if (reported == n) continue;
                            reported = n;
                            Log.Warn("module '" + n + "' looks like the identity library.");
                            Log.Info("if the trial still refuses, rerun with -dll " + n);
                        }
                    }
                    continue;
                }

                uint libSize;
                ulong libBase = Proc.ModuleBase(pid, options.LibModule, out libSize);
                if (libBase == 0) continue;   // load still settling

                byte[] site = Proc.Read(process, libBase + options.RvaStart, 2);
                bool alreadyArmed = site != null && site[0] == 0xFF && site[1] == 0x25;
                if (!alreadyArmed)
                {
                    int count = ArmIdentityAt(process, pid, trampolineBase, ref offset,
                        report.SeedSlot, options, libBase);
                    if (count > 0) Log.Ok("identity armed on lazy load: " + count + " entry point(s)");
                }

                // Release the client thread whatever happened - a failed arm
                // must not hang the login forever; the prologue check and the
                // warnings above tell the user why.
                Proc.Write(process, goFlag, BitConverter.GetBytes((ulong)1));
                Proc.Write(process, loadedFlag, new byte[8]);
            }
        }

        // 14-byte absolute jmp, nop-padded to the stolen length.
        private static bool HookJump(IntPtr process, ulong site, ulong destination, int stolenLength)
        {
            var patch = new byte[stolenLength];
            patch[0] = 0xFF;
            patch[1] = 0x25;
            patch[2] = 0x00; patch[3] = 0x00; patch[4] = 0x00; patch[5] = 0x00;
            Array.Copy(BitConverter.GetBytes(destination), 0, patch, 6, 8);
            for (int i = 14; i < stolenLength; i++) patch[i] = 0x90;

            uint old;
            if (!Native.VirtualProtectEx(process, new IntPtr((long)site), new IntPtr(stolenLength),
                Native.PAGE_EXECUTE_READWRITE, out old))
            {
                Log.Fail("VirtualProtectEx failed at 0x" + site.ToString("X", CultureInfo.InvariantCulture));
                return false;
            }

            bool ok = Proc.Write(process, site, patch);
            uint ignored;
            Native.VirtualProtectEx(process, new IntPtr((long)site), new IntPtr(stolenLength), old, out ignored);

            if (ok) Native.FlushInstructionCache(process, new IntPtr((long)site), new IntPtr(stolenLength));
            return ok;
        }

        // A 14-byte jump needs 14 bytes of patchable space. A short getter
        // padded with int3 up to the next function is fine; a window that rets
        // mid-jump without trailing padding would spill into the neighbour,
        // so the hook is skipped instead of corrupting whatever follows.
        private static bool GetterPatchSafe(IntPtr process, ulong getter)
        {
            byte[] head = Proc.Read(process, getter, 16);
            if (head == null) return false;

            int ret = -1;
            for (int i = 0; i < 14; i++)
                if (head[i] == 0xC3) { ret = i; break; }
            if (ret < 0) return true;

            for (int i = ret + 1; i < 14; i++)
                if (head[i] != 0xCC) return false;
            return true;
        }

        // -------------------------------------------------------------------
        //  diagnostics
        // -------------------------------------------------------------------
        public static void Verify(IntPtr process, uint pid, Options options)
        {
            Log.Step("Modules");
            List<Native.MODULEENTRY32W> modules = Proc.Modules(pid);
            ulong exeBase = 0;
            ulong libBase = 0;
            ulong qtBase = 0;
            foreach (Native.MODULEENTRY32W m in modules)
            {
                if (string.Equals(m.szModule, ExitLagExe, StringComparison.OrdinalIgnoreCase))
                    exeBase = (ulong)m.modBaseAddr.ToInt64();
                else if (string.Equals(m.szModule, LibModule, StringComparison.OrdinalIgnoreCase))
                    libBase = (ulong)m.modBaseAddr.ToInt64();
                else if (string.Equals(m.szModule, "Qt6Network.dll", StringComparison.OrdinalIgnoreCase))
                    qtBase = (ulong)m.modBaseAddr.ToInt64();
            }

            Console.WriteLine("  modules        : " + modules.Count);
            Console.WriteLine("  ExitLag.exe    : " + (exeBase != 0 ? "0x" + exeBase.ToString("X") : "missing"));
            Console.WriteLine("  libexitlag.dll : " + (libBase != 0 ? "0x" + libBase.ToString("X") : "missing"));
            Console.WriteLine("  Qt6Network.dll : " + (qtBase != 0 ? "0x" + qtBase.ToString("X") : "missing"));

            if (exeBase != 0)
            {
                Log.Step("StartOptions call sites");
                ulong size = Proc.ImageSize(process, exeBase);
                if (size == 0) size = 0x08000000;
                Sig loose = Sig.Parse("48 8B D3 48 8D ?? ?? FF 15 ?? ?? ?? ?? 90");
                List<ulong> hits = Scanner.ScanAll(process, exeBase, size, loose, 8);
                if (hits.Count == 0) Log.Warn("no candidate call site");
                foreach (ulong hit in hits)
                    Console.WriteLine("  0x" + hit.ToString("X") + "   RVA 0x" + (hit - exeBase).ToString("X"));
            }

            if (libBase != 0)
            {
                Log.Step("libexitlag prologues");
                byte[] expected = new byte[]
                {
                    0x48, 0x89, 0x5C, 0x24, 0x08,
                    0x48, 0x89, 0x6C, 0x24, 0x18,
                    0x48, 0x89, 0x74, 0x24, 0x20
                };
                ReportRva(process, libBase, "API::start", options.RvaStart, expected);
                ReportRva(process, libBase, "API::login_again", options.RvaLogin, expected);
                ReportRva(process, libBase, "API::get_user_hwid", options.RvaGetter, null);

                Log.Step("prologue candidates (for a stale RVA)");
                ulong libSize = Proc.ImageSize(process, libBase);
                if (libSize == 0) libSize = 0x04000000;
                List<ulong> hits = Scanner.ScanAll(process, libBase, libSize,
                    new Sig { Value = expected, IsFixed = AllFixed(expected.Length) }, 16);
                foreach (ulong hit in hits)
                    Console.WriteLine("  0x" + hit.ToString("X") + "   RVA 0x" + (hit - libBase).ToString("X"));
            }
        }

        private static bool[] AllFixed(int length)
        {
            var flags = new bool[length];
            for (int i = 0; i < length; i++) flags[i] = true;
            return flags;
        }

        private static void ReportRva(IntPtr process, ulong baseAddress, string name,
                                      ulong rva, byte[] expected)
        {
            ulong site = baseAddress + rva;
            byte[] head = Proc.Read(process, site, expected == null ? 8 : expected.Length);
            if (head == null)
            {
                Console.WriteLine("  " + name.PadRight(20) + " RVA 0x" + rva.ToString("X")
                                  + "  unreadable");
                return;
            }
            string verdict = "ok";
            if (expected != null)
            {
                for (int i = 0; i < expected.Length; i++)
                {
                    if (head[i] != expected[i]) { verdict = "PROLOGUE MISMATCH"; break; }
                }
            }
            Console.WriteLine("  " + name.PadRight(20) + " RVA 0x" + rva.ToString("X")
                              + "  " + verdict);
        }

        public static void Dump(IntPtr process, uint pid, string directory)
        {
            Directory.CreateDirectory(directory);
            foreach (Native.MODULEENTRY32W m in Proc.Modules(pid))
            {
                bool wanted = string.Equals(m.szModule, ExitLagExe, StringComparison.OrdinalIgnoreCase)
                           || string.Equals(m.szModule, LibModule, StringComparison.OrdinalIgnoreCase);
                if (!wanted) continue;

                ulong baseAddress = (ulong)m.modBaseAddr.ToInt64();
                ulong size = Proc.ImageSize(process, baseAddress);
                if (size == 0) size = m.modBaseSize;
                if (size == 0) continue;

                var image = new byte[size];
                int chunk = 0x10000;
                int done = 0;
                while (done < (int)size)
                {
                    int take = Math.Min(chunk, (int)size - done);
                    byte[] block = Proc.Read(process, baseAddress + (ulong)done, take);
                    if (block != null) Array.Copy(block, 0, image, done, take);
                    done += take;
                }

                string path = Path.Combine(directory, m.szModule);
                File.WriteAllBytes(path, image);
                Log.Ok("dumped " + path + " (" + image.Length + " bytes)");
            }
        }
    }

    // -----------------------------------------------------------------------
    //  identity wipe
    // -----------------------------------------------------------------------

    internal static class Wipe
    {
        public static void Run()
        {
            Log.Step("Stopping ExitLag processes and services");
            Run("sc", "stop ExitLag");
            Run("sc", "stop ExitLagService");
            Run("sc", "stop libexitlag");
            Run("sc", "stop ExitLagHelperService");
            System.Threading.Thread.Sleep(400);

            for (int pass = 0; pass < 8; pass++)
            {
                bool any = Proc.FindPid("ExitLag.exe") != 0
                           || Proc.FindPid("libexitlag.exe") != 0
                           || Proc.FindPid("ExitLagService.exe") != 0
                           || Proc.FindPid("ExitLagHelper.exe") != 0;
                if (!any) break;
                Run("taskkill", "/F /T /IM ExitLag.exe");
                Run("taskkill", "/F /T /IM libexitlag.exe");
                Run("taskkill", "/F /T /IM ExitLagService.exe");
                Run("taskkill", "/F /T /IM ExitLagHelper.exe");
                System.Threading.Thread.Sleep(250);
            }

            Log.Step("Clearing persisted install identity");

            string[] roots = new string[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
            };

            foreach (string root in roots)
            {
                if (string.IsNullOrEmpty(root) || !Directory.Exists(root)) continue;
                Remove(Path.Combine(root, "ExitLag"));
                Remove(Path.Combine(root, "exitlag"));
                Remove(Path.Combine(root, "ExitLagSpoofer"));
            }

            string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!string.IsNullOrEmpty(profile))
                Remove(Path.Combine(Path.Combine(profile, "Documents"), "ExitLag"));

            string[] installDirs = new string[]
            {
                @"C:\Program Files\ExitLag",
                @"C:\Program Files (x86)\ExitLag"
            };

            string[] patterns = new string[] { "*.db", "*.sqlite", "*.sqlite3", "*.ini", "*.dat" };
            foreach (string dir in installDirs)
            {
                if (!Directory.Exists(dir)) continue;
                foreach (string pattern in patterns)
                {
                    try
                    {
                        foreach (string file in Directory.GetFiles(dir, pattern))
                            File.Delete(file);
                    }
                    catch (Exception ex) { Log.Dbgr("skip " + ex.Message); }
                }
                Remove(Path.Combine(dir, "data"));
                Remove(Path.Combine(dir, "cache"));
                Remove(Path.Combine(dir, "config"));
                Remove(Path.Combine(dir, "settings"));
            }

            Run("reg", "delete \"HKCU\\Software\\ExitLag\" /f");
            Run("reg", "delete \"HKCU\\Software\\exitlag\" /f");
            Run("reg", "delete \"HKLM\\Software\\ExitLag\" /f");
            Run("reg", "delete \"HKLM\\Software\\WOW6432Node\\ExitLag\" /f");

            Log.Ok("identity cache cleared");
        }

        private static void Remove(string path)
        {
            if (!Directory.Exists(path)) return;
            try
            {
                Directory.Delete(path, true);
                Log.Dbgr("removed " + path);
            }
            catch (Exception ex)
            {
                Log.Warn("could not remove " + path + ": " + ex.Message);
            }
        }

        private static void Run(string file, string arguments)
        {
            try
            {
                var info = new ProcessStartInfo(file, arguments);
                info.UseShellExecute = false;
                info.CreateNoWindow = true;
                info.RedirectStandardOutput = true;
                info.RedirectStandardError = true;
                using (Process p = Process.Start(info))
                {
                    if (p == null) return;
                    p.StandardOutput.ReadToEnd();
                    p.StandardError.ReadToEnd();
                    p.WaitForExit(15000);
                }
            }
            catch { }
        }
    }

    // -----------------------------------------------------------------------
    //  program
    // -----------------------------------------------------------------------

    internal static class Program
    {
        private static Options _opts;

        private static int Main(string[] args)
        {
            _opts = ParseArgs(args);
            Log.Quiet = _opts.Quiet;
            Log.Banner();

            if (!Environment.Is64BitOperatingSystem || !Environment.Is64BitProcess)
            {
                Log.Fail("this tool has to run as x64 - rebuild with build.cmd");
                Pause();
                return 4;
            }

            string mode = _opts.Mode;

            // Fail fast when not elevated: everything except -emit needs an
            // admin token, and finding that out AFTER the wipe/launch leaves
            // an unpatched client running behind a wiped identity.
            if (mode != "emit" && Environment.OSVersion.Platform == PlatformID.Win32NT)
            {
                try
                {
                    if (!IsElevated())
                    {
                        Log.Fail("not elevated - right-click ExitLagPatch.exe -> 'Run as administrator'");
                        Log.Info("the ExitLag client runs elevated (it loads a driver),");
                        Log.Info("so the patcher needs the same token to open it.");
                        Pause();
                        return 3;
                    }
                }
                catch (Exception) { /* identity unavailable here - OpenProcess reports it */ }
            }

            try
            {
                if (mode == "wipe")
                {
                    Wipe.Run();
                    Pause();
                    return 0;
                }

                // Offline self-check: write every shellcode blob to disk so the
                // byte streams can be disassembled without a Windows target.
                if (mode == "emit")
                {
                    EmitPayloads(_opts.DumpDir);
                    Pause();
                    return 0;
                }

                if (!Native.EnableDebugPrivilege())
                    Log.Dbgr("SeDebugPrivilege not granted, continuing");

                uint pid = Proc.FindPid(Patcher.ExitLagExe);

                if (mode == "attach" && pid == 0)
                {
                    Log.Fail("ExitLag.exe is not running.");
                    Pause();
                    return 2;
                }

                if (pid == 0)
                {
                    if (mode == "run")
                    {
                        if (!_opts.NoWipe) Wipe.Run();
                        if (!_opts.NoLaunch) Launch();
                        pid = WaitForProcess(30);
                    }
                    else if (mode == "verify" || mode == "dump")
                    {
                        Log.Fail("ExitLag.exe is not running - start it first.");
                        Pause();
                        return 2;
                    }
                }
                else if (mode == "run")
                {
                    Log.Info("ExitLag.exe already running, patching in place");
                }

                if (pid == 0)
                {
                    Log.Fail("ExitLag.exe did not start.");
                    Pause();
                    return 2;
                }
                Log.Hex("pid", pid);

                IntPtr process = Native.OpenProcess(Native.PROCESS_ALL_ACCESS, false, pid);
                if (process == IntPtr.Zero)
                {
                    Log.Fail("OpenProcess failed (" + Marshal.GetLastWin32Error() + ") - run elevated.");
                    Pause();
                    return 3;
                }

                try
                {
                    if (mode == "dump")
                    {
                        Patcher.Dump(process, pid, _opts.DumpDir);
                        Pause();
                        return 0;
                    }
                    if (mode == "verify")
                    {
                        Patcher.Verify(process, pid, _opts);
                        Pause();
                        return 0;
                    }

                    // ExitLag spawns its helper tree a moment after the window,
                    // give the module list time to settle before scanning.
                    System.Threading.Thread.Sleep(1000);

                    Report report = Patcher.Run(process, pid, _opts);
                    Summary(report, mode);

                    if (report.WatchLoaders > 0 && report.ProtocolHooks == 0)
                    {
                        // Blocks until the client loads the identity library
                        // (or the window is closed). The handle must stay open
                        // for the whole watch, so this lives inside the try.
                        Patcher.WatchAndArmIdentity(process, pid, report, _opts);
                    }
                }
                finally { Native.CloseHandle(process); }

                Pause();
                return 0;
            }
            catch (Exception ex)
            {
                Log.Fail(ex.GetType().Name + ": " + ex.Message);
                Log.Dbgr(ex.StackTrace);
                Pause();
                return 1;
            }
        }

        private static void Summary(Report report, string mode)
        {
            Log.Step("summary");
            Row(report.StartOptions, "StartOptions id strings", "inline hook");
            Row(report.Adapters || report.AdaptersQt, "adapter MAC", "IAT wrapper");
            Row(report.Concurrency, "hardware concurrency",
                report.Concurrency ? report.ConcurrencyValue + " threads" : "unpatched");
            Row(report.ProtocolHooks > 0, "libexitlag identity",
                report.ProtocolHooks + " entry point(s)");
            if (report.ProtocolHooks == 0 && report.WatchLoaders > 0)
                Row(true, "lazy-load watch", report.WatchLoaders + " loader hook(s) - arms on login");

            Console.WriteLine();
            if (report.ProtocolHooks > 0)
                Log.Ok("new device identity is live for this run.");
            else if (report.WatchLoaders > 0)
                Log.Ok("identity is live the moment the client loads libexitlag.");
            else
                Log.Warn("identity hooks could not be armed this run.");
            Log.Info("create the account now - the id resets when ExitLag restarts.");
            if (mode == "run") Log.Info("run again (no -nowipe) for the next account.");
        }

        private static void Row(bool ok, string name, string detail)
        {
            ConsoleColor prev = Console.ForegroundColor;
            try
            {
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.Write("      ");
                Console.ForegroundColor = ok ? ConsoleColor.Green : ConsoleColor.DarkGray;
                Console.Write(ok ? "*" : "-");
                Console.ForegroundColor = ConsoleColor.Gray;
                Console.Write("  " + name.PadRight(26));
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.Write("....  ");
                Console.ForegroundColor = ok ? ConsoleColor.Green : ConsoleColor.DarkGray;
                Console.WriteLine(detail);
            }
            finally { Console.ForegroundColor = prev; }
        }

        private static uint WaitForProcess(int seconds)
        {
            for (int i = 0; i < seconds * 2; i++)
            {
                uint pid = Proc.FindPid(Patcher.ExitLagExe);
                if (pid != 0) return pid;
                System.Threading.Thread.Sleep(500);
            }
            return 0;
        }

        // Deterministic inputs so the emitted blobs are reproducible and the
        // jump targets are recognisable in a disassembler.
        private static void EmitPayloads(string directory)
        {
            Directory.CreateDirectory(directory);
            var stolen = new byte[] { 0x48, 0x8B, 0xD3, 0x48, 0x8D, 0x4D, 0x27 };
            var prologue = new byte[]
            {
                0x48, 0x89, 0x5C, 0x24, 0x08,
                0x48, 0x89, 0x6C, 0x24, 0x18,
                0x48, 0x89, 0x74, 0x24, 0x20
            };

            File.WriteAllBytes(Path.Combine(directory, "startoptions.bin"),
                Payload.StartOptionsHook(stolen, 0x1111111111111101UL,
                                         0x2222222222222202UL, 0x3333333333333303UL));
            File.WriteAllBytes(Path.Combine(directory, "protobuf.bin"),
                Payload.ProtobufHook(prologue, 0x2222222222222202UL, 0x3333333333333303UL));
            File.WriteAllBytes(Path.Combine(directory, "getter.bin"),
                Payload.GetterHook(0x3333333333333303UL));
            File.WriteAllBytes(Path.Combine(directory, "adapter.bin"),
                Payload.AdapterHook(0x1111111111111101UL));

            Log.Ok("payload blobs written to " + Path.GetFullPath(directory));
        }

        private static void Launch()
        {
            string[] candidates = new string[]
            {
                Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "ExitLag.exe"),
                @"C:\Program Files\ExitLag\ExitLag.exe",
                @"C:\Program Files (x86)\ExitLag\ExitLag.exe"
            };

            foreach (string candidate in candidates)
            {
                if (!File.Exists(candidate)) continue;
                try
                {
                    var info = new ProcessStartInfo(candidate);
                    info.WorkingDirectory = Path.GetDirectoryName(candidate);
                    info.UseShellExecute = true;
                    Process.Start(info);
                    Log.Ok("launched " + candidate);
                    return;
                }
                catch (Exception ex) { Log.Warn("launch failed: " + ex.Message); }
            }
            Log.Warn("ExitLag.exe not found in the usual places - start it yourself.");
        }

        private static void Pause()
        {
            if (_opts != null && _opts.Quiet) return;
            if (!Environment.UserInteractive) return;
            try
            {
                Console.WriteLine();
                Console.Write("  press enter to close");
                Console.ReadLine();
            }
            catch (IOException) { }
        }

        private static Options ParseArgs(string[] args)
        {
            var options = new Options();
            string[] all = Environment.GetCommandLineArgs();
            if (all.Length > 1)
            {
                options.RawArgs = new string[all.Length - 1];
                Array.Copy(all, 1, options.RawArgs, 0, all.Length - 1);
            }
            else options.RawArgs = new string[0];

            for (int i = 0; i < args.Length; i++)
            {
                string raw = args[i];
                if (raw == null || raw.Length == 0) continue;

                if (raw[0] == '-' || raw[0] == '/')
                {
                    string flag = raw.Substring(1).ToLowerInvariant();
                    switch (flag)
                    {
                        case "run": options.Mode = "run"; break;
                        case "attach": options.Mode = "attach"; break;
                        case "wipe": options.Mode = "wipe"; break;
                        case "verify": options.Mode = "verify"; break;
                        case "dump": options.Mode = "dump"; break;
                        case "emit": options.Mode = "emit"; break;
                        case "nowipe": options.NoWipe = true; break;
                        case "nolaunch": options.NoLaunch = true; break;
                        case "quiet": options.Quiet = true; break;
                        case "rva":
                        {
                            if (i + 1 < args.Length)
                            {
                                string[] parts = args[++i].Split(',');
                                if (parts.Length == 3)
                                {
                                    options.RvaStart = ParseHex(parts[0], options.RvaStart);
                                    options.RvaLogin = ParseHex(parts[1], options.RvaLogin);
                                    options.RvaGetter = ParseHex(parts[2], options.RvaGetter);
                                    options.RvaOverridden = true;
                                }
                                else Log.Warn("-rva wants <start>,<login>,<getter>");
                            }
                            break;
                        }
                        case "dll":
                            if (i + 1 < args.Length) options.LibModule = args[++i];
                            else Log.Warn("-dll wants a module name");
                            break;
                        case "h":
                        case "help":
                        case "?":
                            Usage();
                            Environment.Exit(0);
                            break;
                        default:
                            Log.Warn("unknown flag: " + raw);
                            break;
                    }
                }
                else if (options.Mode == "dump" || options.Mode == "emit")
                {
                    options.DumpDir = raw;
                }
            }
            return options;
        }

        // Admin-token check for the fail-fast elevation gate. Only called on
        // Windows; on the Linux verification bench the gate is skipped.
        private static bool IsElevated()
        {
            WindowsIdentity identity = WindowsIdentity.GetCurrent();
            try
            {
                return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
            }
            finally { identity.Dispose(); }
        }

        private static ulong ParseHex(string text, ulong fallback)
        {
            ulong value;
            if (ulong.TryParse(text.Trim().Replace("0x", ""), NumberStyles.HexNumber,
                               CultureInfo.InvariantCulture, out value))
                return value;
            return fallback;
        }

        private static void Usage()
        {
            Console.WriteLine("  usage");
            Console.WriteLine("    ExitLagPatch.exe                 wipe, launch, patch");
            Console.WriteLine("    ExitLagPatch.exe -attach         patch a running ExitLag");
            Console.WriteLine("    ExitLagPatch.exe -wipe           clear the stored identity only");
            Console.WriteLine("    ExitLagPatch.exe -verify         modules, call sites, RVA check");
            Console.WriteLine("    ExitLagPatch.exe -dump [dir]     dump modules for IDA");
            Console.WriteLine("    ExitLagPatch.exe -emit [dir]     write the shellcode blobs for inspection");
            Console.WriteLine();
            Console.WriteLine("  flags");
            Console.WriteLine("    -noLaunch        do not start ExitLag");
            Console.WriteLine("    -quiet           no pause at the end");
            Console.WriteLine("    -rva s,l,g       override libexitlag RVAs (hex)");
            Console.WriteLine("    -dll name        identity module to watch (default libexitlag.dll)");
            Console.WriteLine();
            Console.WriteLine("  run as administrator, x64 build");
        }
    }
}
