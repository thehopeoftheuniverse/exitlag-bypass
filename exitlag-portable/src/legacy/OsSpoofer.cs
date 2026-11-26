// ---------------------------------------------------------------------------
//  ExitLagSpoofer
//  Portable system-mode hardware identity reset scoped to an ExitLag install.
//
//  .NET Framework 4.x, single source file, zero external packages.
//  Build with build.cmd (csc.exe) -> dist\ExitLagSpoofer.exe
//
//  Modes
//    ExitLagSpoofer.exe                       pick ExitLag.exe, apply, launch
//    ExitLagSpoofer.exe "C:\...\ExitLag.exe"  apply to that path
//    ExitLagSpoofer.exe -new "C:\...\ExitLag.exe"
//    ExitLagSpoofer.exe -restore
//    ExitLagSpoofer.exe -verify
//    ExitLagSpoofer.exe -show
// ---------------------------------------------------------------------------

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace ExitLagSpoofer
{
    internal sealed class Options
    {
        public string Mode = "apply";
        public string TargetPath;
        public bool ForceNew;
        public bool NoLaunch;
        public bool ElevatedLaunch;
        public bool SkipRegistry;
        public bool SkipSmbios;
        public bool SkipVolume;
        public bool SkipNetwork;
        public bool SkipState;
        public bool Reboot;
        public bool Quiet;
        public bool WipeState;
        public string[] RawArgs;
    }

    internal sealed class MacEntry
    {
        public string AdapterGuid;
        public string AdapterName;
        public string Mac;
        public string OriginalMac;
    }

    internal sealed class BiosProfile
    {
        public string SystemManufacturer;
        public string SystemProductName;
        public string SystemVersion;
        public string SystemSerialNumber;
        public string SystemSku;
        public string SystemFamily;
        public string BoardManufacturer;
        public string BoardProduct;
        public string BoardSerialNumber;
        public string BiosVendor;
        public string BiosVersion;
        public string BiosReleaseDate;
        public string[] BiosVersionList;
    }

    internal sealed class Profile
    {
        public string Created;
        public string MachineGuid;
        public string ProductId;
        public int InstallDate;
        public string VolumeSerial64;
        public byte[] SmbiosUuid;
        public BiosProfile Bios = new BiosProfile();
        public List<MacEntry> Macs = new List<MacEntry>();
    }

    internal sealed class RegBackup
    {
        public string Path;
        public string Name;
        public string Kind;
        public bool Existed;
        public string Payload;
    }

    internal sealed class Backup
    {
        public string Created;
        public List<RegBackup> Registry = new List<RegBackup>();
        public byte[] SmbiosBlob;
        public string VolumeDrive;
        public ulong VolumeSerial;
    }

    // -----------------------------------------------------------------------
    //  Native
    // -----------------------------------------------------------------------
    internal static class Native
    {
        private const uint GENERIC_READ = 0x80000000;
        private const uint GENERIC_WRITE = 0x40000000;
        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint FILE_SHARE_WRITE = 0x00000002;
        private const uint OPEN_EXISTING = 3;
        private const uint FSCTL_LOCK_VOLUME = 0x00090018;
        private const uint FSCTL_DISMOUNT_VOLUME = 0x00090020;

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern SafeFileHandle CreateFile(string name, uint access, uint share,
            IntPtr security, uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(SafeFileHandle handle, uint code,
            IntPtr inBuffer, uint inSize, IntPtr outBuffer, uint outSize, out uint returned, IntPtr overlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ReadFile(SafeFileHandle handle, byte[] buffer, uint count, out uint read, IntPtr overlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool WriteFile(SafeFileHandle handle, byte[] buffer, uint count, out uint written, IntPtr overlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFilePointerEx(SafeFileHandle handle, long distance, out long position, uint method);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool FlushFileBuffers(SafeFileHandle handle);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool GetVolumeInformation(string root, StringBuilder label, uint labelLength,
            out uint serial, out uint maxComponent, out uint flags, StringBuilder fileSystem, uint fileSystemLength);

        public static string ReadApiSerial(string drive)
        {
            var label = new StringBuilder(261);
            var fs = new StringBuilder(261);
            uint serial, maxComponent, flags;
            if (!GetVolumeInformation(drive + "\\", label, 261, out serial, out maxComponent,
                                      out flags, fs, 261))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),
                    "GetVolumeInformation " + drive);
            return serial.ToString("X8");
        }

        public static ulong ReadBootSerial(string drive)
        {
            using (SafeFileHandle handle = Open(drive, false))
            {
                var boot = new byte[512];
                uint got;
                if (!ReadFile(handle, boot, 512, out got, IntPtr.Zero) || got != 512)
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),
                        "read boot sector " + drive);
                if (!IsNtfs(boot))
                    throw new InvalidOperationException("volume is not NTFS: " + drive);
                return BitConverter.ToUInt64(boot, 0x48);
            }
        }

        public static ulong WriteBootSerial(string drive, ulong serial, out string access)
        {
            access = "lock";
            using (SafeFileHandle handle = Open(drive, true))
            {
                uint returned;
                bool locked = DeviceIoControl(handle, FSCTL_LOCK_VOLUME, IntPtr.Zero, 0,
                                              IntPtr.Zero, 0, out returned, IntPtr.Zero);
                if (!locked)
                {
                    access = "dismount";
                    DeviceIoControl(handle, FSCTL_DISMOUNT_VOLUME, IntPtr.Zero, 0,
                                    IntPtr.Zero, 0, out returned, IntPtr.Zero);
                }

                var boot = new byte[512];
                uint got;
                if (!ReadFile(handle, boot, 512, out got, IntPtr.Zero) || got != 512)
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),
                        "read boot sector " + drive);
                if (!IsNtfs(boot))
                    throw new InvalidOperationException("volume is not NTFS: " + drive);

                ulong previous = BitConverter.ToUInt64(boot, 0x48);
                Array.Copy(BitConverter.GetBytes(serial), 0, boot, 0x48, 8);

                long position;
                SetFilePointerEx(handle, 0, out position, 0);
                uint written;
                if (!WriteFile(handle, boot, 512, out written, IntPtr.Zero) || written != 512)
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),
                        "write boot sector " + drive);

                FlushFileBuffers(handle);
                DeviceIoControl(handle, FSCTL_DISMOUNT_VOLUME, IntPtr.Zero, 0,
                                IntPtr.Zero, 0, out returned, IntPtr.Zero);
                return previous;
            }
        }

        private static SafeFileHandle Open(string drive, bool writable)
        {
            string device = @"\\.\" + drive.TrimEnd('\\');
            uint access = GENERIC_READ | (writable ? GENERIC_WRITE : 0);
            SafeFileHandle handle = CreateFile(device, access, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                               IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
            if (handle.IsInvalid)
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),
                    "open " + device);
            return handle;
        }

        private static bool IsNtfs(byte[] buffer)
        {
            return buffer.Length >= 512
                && buffer[3] == (byte)'N' && buffer[4] == (byte)'T'
                && buffer[5] == (byte)'F' && buffer[6] == (byte)'S';
        }

        // --- SMBIOS ---------------------------------------------------------

        public static bool TryGetSmbiosUuid(byte[] blob, out byte[] uuid)
        {
            uuid = null;
            int offset;
            if (!FindSystemInfo(blob, out offset)) return false;
            uuid = new byte[16];
            Array.Copy(blob, offset + 8, uuid, 0, 16);
            return true;
        }

        public static bool PatchSmbiosUuid(byte[] blob, byte[] uuid)
        {
            if (uuid == null || uuid.Length != 16)
                throw new ArgumentException("uuid must be 16 bytes");
            int offset;
            if (!FindSystemInfo(blob, out offset)) return false;
            Array.Copy(uuid, 0, blob, offset + 8, 16);
            return true;
        }

        private static bool FindSystemInfo(byte[] blob, out int offset)
        {
            offset = -1;
            if (blob == null || blob.Length < 8) return false;

            // The registry blob is RawSMBIOSData when the 8 byte header lines up:
            // 0: Used20CallingMethod, 1: major, 2: minor, 3: dmi revision, 4..7: length.
            int start = 0;
            if (blob[0] <= 1 && blob[1] >= 2 && blob[1] <= 3)
            {
                uint declared = BitConverter.ToUInt32(blob, 4);
                if ((long)declared + 8 == blob.Length) start = 8;
            }

            int i = start;
            for (int guard = 0; guard < 512; guard++)
            {
                if (i + 4 > blob.Length) return false;
                byte type = blob[i];
                byte length = blob[i + 1];
                if (length < 4) return false;

                if (type == 1)
                {
                    if (length < 0x19) return false;
                    offset = i;
                    return true;
                }
                if (type == 127) return false;

                int j = i + length;
                while (j + 1 < blob.Length && !(blob[j] == 0 && blob[j + 1] == 0)) j++;
                j += 2;
                if (j <= i) return false;
                i = j;
            }
            return false;
        }
    }

    // -----------------------------------------------------------------------
    //  Program
    // -----------------------------------------------------------------------
    internal static class Program
    {
        private static string _baseDir;
        private static string _profilePath;
        private static string _backupPath;
        private static Options _opts;

        private static readonly Regex IdentityFileRegex = new Regex(
            @"device|hwid|machine|uuid|fingerprint|trial|licen[cs]e|activation|identif",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly string[][] Vendors = new string[][]
        {
            new string[] { "ASUSTeK COMPUTER INC.", "ROG STRIX B650E-F GAMING WIFI", "ASUSTeK COMPUTER INC.", "American Megatrends Inc.", "ASUS" },
            new string[] { "Micro-Star International Co., Ltd.", "MS-7D75", "Micro-Star International Co., Ltd.", "American Megatrends Inc.", "MSI" },
            new string[] { "Gigabyte Technology Co., Ltd.", "B650 AORUS ELITE AX", "Gigabyte Technology Co., Ltd.", "American Megatrends Inc.", "Gigabyte" },
            new string[] { "LENOVO", "82B1", "LENOVO", "LENOVO", "Legion" },
            new string[] { "Dell Inc.", "0K3FXN", "Dell Inc.", "Dell Inc.", "XPS" },
            new string[] { "ASRock", "B650 PG Lightning", "ASRock", "American Megatrends Inc.", "ASRock" }
        };

        [STAThread]
        private static int Main(string[] args)
        {
            _opts = ParseArgs(args);
            Application.EnableVisualStyles();

            string assemblyPath = System.Reflection.Assembly.GetExecutingAssembly().Location;
            _baseDir = Path.GetDirectoryName(assemblyPath);
            if (string.IsNullOrEmpty(_baseDir) || !CanWrite(_baseDir))
            {
                _baseDir = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    "ExitLagSpoofer");
            }
            Directory.CreateDirectory(_baseDir);
            _profilePath = Path.Combine(_baseDir, "profile.dat");
            _backupPath = Path.Combine(_baseDir, "original.dat");

            Banner();

            if (_opts.Mode == "help") { Usage(); Pause(); return 0; }

            bool needsAdmin = _opts.Mode == "apply" || _opts.Mode == "restore";
            if (needsAdmin && !IsAdmin())
            {
                Note("administrator rights required, relaunching elevated");
                if (Elevate(_opts.RawArgs) == 0) return 0;
                Warn("elevation was declined");
                Pause();
                return 3;
            }

            try
            {
                if (_opts.Mode == "show") { ShowProfile(); return 0; }
                if (_opts.Mode == "verify") { Verify(); return 0; }
                if (_opts.Mode == "restore") { Restore(); Pause(); return 0; }
                return Apply();
            }
            catch (Exception ex)
            {
                Err(ex.GetType().Name + ": " + ex.Message);
                Pause();
                return 1;
            }
        }

        // --- argument parsing ----------------------------------------------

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

            foreach (string raw in args)
            {
                if (raw == null || raw.Length == 0) continue;
                if (raw[0] == '-' || raw[0] == '/')
                {
                    string flag = raw.Substring(1).Trim().ToLowerInvariant();
                    switch (flag)
                    {
                        case "new":
                        case "n": options.ForceNew = true; break;
                        case "restore": options.Mode = "restore"; break;
                        case "show": options.Mode = "show"; break;
                        case "verify": options.Mode = "verify"; break;
                        case "help":
                        case "h":
                        case "?": options.Mode = "help"; break;
                        case "apply": options.Mode = "apply"; break;
                        case "nolaunch": options.NoLaunch = true; break;
                        case "elevated": options.ElevatedLaunch = true; break;
                        case "skipregistry": options.SkipRegistry = true; break;
                        case "skipsmbios": options.SkipSmbios = true; break;
                        case "skipvolume": options.SkipVolume = true; break;
                        case "skipnetwork": options.SkipNetwork = true; break;
                        case "skipstate": options.SkipState = true; break;
                        case "reboot": options.Reboot = true; break;
                        case "quiet": options.Quiet = true; break;
                        case "wipestate": options.WipeState = true; break;
                        default: Warn("unknown flag: " + raw); break;
                    }
                }
                else if (options.TargetPath == null) options.TargetPath = raw;
            }
            return options;
        }

        // --- console --------------------------------------------------------

        private static void Color(string text, ConsoleColor color)
        {
            try
            {
                ConsoleColor previous = Console.ForegroundColor;
                Console.ForegroundColor = color;
                Console.WriteLine(text);
                Console.ForegroundColor = previous;
            }
            catch (IOException) { Console.WriteLine(text); }
        }

        private static void Step(string text) { Color("  [*] " + text, ConsoleColor.Cyan); }
        private static void Ok(string text) { Color("  [+] " + text, ConsoleColor.Green); }
        private static void Note(string text) { Color("  [~] " + text, ConsoleColor.DarkGray); }
        private static void Warn(string text) { Color("  [!] " + text, ConsoleColor.Yellow); }
        private static void Err(string text) { Color("  [-] " + text, ConsoleColor.Red); }

        private static void Banner()
        {
            Console.WriteLine();
            Color("  ExitLagSpoofer  -  portable identity reset", ConsoleColor.White);
            Color("  ----------------------------------------", ConsoleColor.DarkGray);
            Color("  mode    : " + _opts.Mode, ConsoleColor.Gray);
            if (!string.IsNullOrEmpty(_opts.TargetPath))
                Color("  target  : " + _opts.TargetPath, ConsoleColor.Gray);
            Console.WriteLine();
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

        private static void Usage()
        {
            Console.WriteLine("  usage");
            Console.WriteLine("    ExitLagSpoofer.exe                        pick ExitLag.exe, apply, launch");
            Console.WriteLine("    ExitLagSpoofer.exe \"C:\\...\\ExitLag.exe\"   apply to that path");
            Console.WriteLine("    ExitLagSpoofer.exe -new <path>            force a fresh identity");
            Console.WriteLine("    ExitLagSpoofer.exe -restore               put every original back");
            Console.WriteLine("    ExitLagSpoofer.exe -verify                live values vs stored identity");
            Console.WriteLine("    ExitLagSpoofer.exe -show                  dump profile and backup manifest");
            Console.WriteLine();
            Console.WriteLine("  flags");
            Console.WriteLine("    -nolaunch       do not start ExitLag after applying");
            Console.WriteLine("    -elevated       launch ExitLag at admin integrity (default: user)");
            Console.WriteLine("    -skipregistry   skip MachineGuid / ProductId / BIOS strings");
            Console.WriteLine("    -skipsmbios     skip the SMBIOS cache uuid patch");
            Console.WriteLine("    -skipvolume     skip the NTFS volume serial rewrite");
            Console.WriteLine("    -skipnetwork    skip the MAC rotation");
            Console.WriteLine("    -skipstate      skip the ExitLag local state wipe");
            Console.WriteLine("    -wipestate      also drop storage.db and log the account out");
            Console.WriteLine("    -reboot         reboot after applying");
            Console.WriteLine("    -quiet          no pause at the end");
            Console.WriteLine();
            Console.WriteLine("  portable files live next to the exe: profile.dat, original.dat, backup\\");
        }

        // --- environment ----------------------------------------------------

        private static bool CanWrite(string directory)
        {
            try
            {
                string probe = Path.Combine(directory, "." + Guid.NewGuid().ToString("N") + ".tmp");
                using (FileStream stream = File.Create(probe)) { }
                File.Delete(probe);
                return true;
            }
            catch { return false; }
        }

        private static bool IsAdmin()
        {
            WindowsIdentity identity = WindowsIdentity.GetCurrent();
            WindowsPrincipal principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }

        private static int Elevate(string[] args)
        {
            try
            {
                var start = new ProcessStartInfo();
                start.FileName = System.Reflection.Assembly.GetExecutingAssembly().Location;
                start.Arguments = QuoteArgs(args);
                start.Verb = "runas";
                start.UseShellExecute = true;
                Process.Start(start);
                return 0;
            }
            catch (Exception ex)
            {
                Warn("could not elevate: " + ex.Message);
                return 3;
            }
        }

        private static string QuoteArgs(string[] args)
        {
            if (args == null || args.Length == 0) return "";
            var builder = new StringBuilder();
            foreach (string arg in args)
            {
                if (builder.Length > 0) builder.Append(' ');
                if (arg.IndexOf(' ') >= 0 || arg.IndexOf('\t') >= 0)
                    builder.Append('"').Append(arg).Append('"');
                else
                    builder.Append(arg);
            }
            return builder.ToString();
        }

        // --- random / formatting -------------------------------------------

        private static byte[] RandomBytes(int count)
        {
            byte[] buffer = new byte[count];
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
                rng.GetBytes(buffer);
            return buffer;
        }

        private static string Hex(byte[] data)
        {
            if (data == null) return "";
            var builder = new StringBuilder(data.Length * 2);
            foreach (byte b in data) builder.Append(b.ToString("x2"));
            return builder.ToString();
        }

        private static string NewAlnum(int length)
        {
            const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
            var builder = new StringBuilder(length);
            byte[] randomness = RandomBytes(length);
            for (int i = 0; i < length; i++)
                builder.Append(alphabet[randomness[i] % alphabet.Length]);
            return builder.ToString();
        }

        private static string NewMac()
        {
            byte[] bytes = RandomBytes(6);
            bytes[0] = (byte)((bytes[0] & 0xFC) | 0x02);
            var builder = new StringBuilder(17);
            for (int i = 0; i < 6; i++)
            {
                if (i > 0) builder.Append(':');
                builder.Append(bytes[i].ToString("x2"));
            }
            return builder.ToString();
        }

        private static string FormatMac(PhysicalAddress address)
        {
            if (address == null) return "";
            byte[] bytes = address.GetAddressBytes();
            var builder = new StringBuilder(bytes.Length * 3);
            for (int i = 0; i < bytes.Length; i++)
            {
                if (i > 0) builder.Append(':');
                builder.Append(bytes[i].ToString("x2"));
            }
            return builder.ToString();
        }

        private static string Enc(string text)
        {
            return Convert.ToBase64String(Encoding.UTF8.GetBytes(text ?? ""));
        }

        private static string Dec(string text)
        {
            return Encoding.UTF8.GetString(Convert.FromBase64String(text));
        }

        private static string ProfileHash(Profile profile)
        {
            var builder = new StringBuilder();
            builder.Append(profile.MachineGuid).Append('|')
                   .Append(profile.ProductId).Append('|')
                   .Append(profile.VolumeSerial64).Append('|')
                   .Append(Hex(profile.SmbiosUuid)).Append('|');
            foreach (MacEntry mac in profile.Macs) builder.Append(mac.Mac).Append(',');

            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(builder.ToString()));
                var text = new StringBuilder();
                for (int i = 0; i < 8; i++) text.Append(hash[i].ToString("x2"));
                return text.ToString();
            }
        }

        // --- profile --------------------------------------------------------

        private static Profile CreateProfile(Profile previous)
        {
            int pick;
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                byte[] seed = new byte[4];
                rng.GetBytes(seed);
                pick = (int)(BitConverter.ToUInt32(seed, 0) % (uint)Vendors.Length);
            }
            string[] vendor = Vendors[pick];

            var profile = new Profile();
            profile.Created = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
            profile.MachineGuid = Guid.NewGuid().ToString();
            profile.ProductId = string.Join("-", new string[]
            {
                NewAlnum(5), NewAlnum(5), NewAlnum(5), NewAlnum(5), NewAlnum(5)
            });
            profile.InstallDate = (int)(new DateTime(2023, 1, 1, 0, 0, 0, DateTimeKind.Utc)
                .AddDays(RandomBytes(1)[0] * 3 + RandomBytes(1)[0])
                .Subtract(new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds);
            profile.VolumeSerial64 = Hex(RandomBytes(8)).ToUpperInvariant();

            profile.SmbiosUuid = RandomBytes(16);
            profile.SmbiosUuid[6] = (byte)((profile.SmbiosUuid[6] & 0x0F) | 0x40);
            profile.SmbiosUuid[8] = (byte)((profile.SmbiosUuid[8] & 0x3F) | 0x80);

            profile.Bios.SystemManufacturer = vendor[0];
            profile.Bios.SystemProductName = vendor[1];
            profile.Bios.SystemVersion = "Rev 1.0" + NewAlnum(2);
            profile.Bios.SystemSerialNumber = NewAlnum(12);
            profile.Bios.SystemSku = "SKU-" + NewAlnum(8);
            profile.Bios.SystemFamily = vendor[4];
            profile.Bios.BoardManufacturer = vendor[2];
            profile.Bios.BoardProduct = vendor[1];
            profile.Bios.BoardSerialNumber = NewAlnum(12);
            profile.Bios.BiosVendor = vendor[3];
            profile.Bios.BiosVersion = "2." + RandomBytes(1)[0].ToString("D2") + "."
                + (1000 + (RandomBytes(2)[0] * 4 + RandomBytes(2)[1]) % 9000).ToString(CultureInfo.InvariantCulture);
            profile.Bios.BiosReleaseDate = new string[]
            {
                "01/12/2024", "03/08/2024", "07/22/2023", "11/05/2024", "02/14/2025"
            }[RandomBytes(1)[0] % 5];
            profile.Bios.BiosVersionList = new string[]
            {
                "ALASKA - 1072009", vendor[3], "American Megatrends - 5000C"
            };

            if (previous != null)
            {
                foreach (MacEntry mac in previous.Macs)
                {
                    profile.Macs.Add(new MacEntry
                    {
                        AdapterGuid = mac.AdapterGuid,
                        AdapterName = mac.AdapterName,
                        Mac = null,
                        OriginalMac = mac.OriginalMac
                    });
                }
            }
            return profile;
        }

        private static Profile LoadProfile()
        {
            if (!File.Exists(_profilePath)) return null;
            var profile = new Profile();
            foreach (string line in File.ReadAllLines(_profilePath))
            {
                int split = line.IndexOf('=');
                if (split <= 0) continue;
                string key = line.Substring(0, split);
                string value = line.Substring(split + 1);

                switch (key)
                {
                    case "created": profile.Created = Dec(value); break;
                    case "machineGuid": profile.MachineGuid = Dec(value); break;
                    case "productId": profile.ProductId = Dec(value); break;
                    case "installDate": int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out profile.InstallDate); break;
                    case "volumeSerial": profile.VolumeSerial64 = Dec(value); break;
                    case "smbiosUuid": profile.SmbiosUuid = Convert.FromBase64String(value); break;
                    case "bios.manufacturer": profile.Bios.SystemManufacturer = Dec(value); break;
                    case "bios.product": profile.Bios.SystemProductName = Dec(value); break;
                    case "bios.version": profile.Bios.SystemVersion = Dec(value); break;
                    case "bios.serial": profile.Bios.SystemSerialNumber = Dec(value); break;
                    case "bios.sku": profile.Bios.SystemSku = Dec(value); break;
                    case "bios.family": profile.Bios.SystemFamily = Dec(value); break;
                    case "bios.boardManufacturer": profile.Bios.BoardManufacturer = Dec(value); break;
                    case "bios.boardProduct": profile.Bios.BoardProduct = Dec(value); break;
                    case "bios.boardSerial": profile.Bios.BoardSerialNumber = Dec(value); break;
                    case "bios.vendor": profile.Bios.BiosVendor = Dec(value); break;
                    case "bios.biosVersion": profile.Bios.BiosVersion = Dec(value); break;
                    case "bios.biosDate": profile.Bios.BiosReleaseDate = Dec(value); break;
                    case "bios.versionList":
                    {
                        string[] parts = Dec(value).Split(new string[] { "\u0001" }, StringSplitOptions.None);
                        profile.Bios.BiosVersionList = parts;
                        break;
                    }
                    case "mac":
                    {
                        string[] parts = value.Split('|');
                        if (parts.Length >= 4)
                        {
                            profile.Macs.Add(new MacEntry
                            {
                                AdapterGuid = Dec(parts[0]),
                                AdapterName = Dec(parts[1]),
                                Mac = Dec(parts[2]),
                                OriginalMac = Dec(parts[3])
                            });
                        }
                        break;
                    }
                }
            }
            if (profile.MachineGuid == null) return null;
            return profile;
        }

        private static void SaveProfile(Profile profile)
        {
            var builder = new StringBuilder();
            builder.AppendLine("schema=1");
            builder.AppendLine("created=" + Enc(profile.Created));
            builder.AppendLine("machineGuid=" + Enc(profile.MachineGuid));
            builder.AppendLine("productId=" + Enc(profile.ProductId));
            builder.AppendLine("installDate=" + profile.InstallDate.ToString(CultureInfo.InvariantCulture));
            builder.AppendLine("volumeSerial=" + Enc(profile.VolumeSerial64));
            builder.AppendLine("smbiosUuid=" + Convert.ToBase64String(profile.SmbiosUuid));
            builder.AppendLine("bios.manufacturer=" + Enc(profile.Bios.SystemManufacturer));
            builder.AppendLine("bios.product=" + Enc(profile.Bios.SystemProductName));
            builder.AppendLine("bios.version=" + Enc(profile.Bios.SystemVersion));
            builder.AppendLine("bios.serial=" + Enc(profile.Bios.SystemSerialNumber));
            builder.AppendLine("bios.sku=" + Enc(profile.Bios.SystemSku));
            builder.AppendLine("bios.family=" + Enc(profile.Bios.SystemFamily));
            builder.AppendLine("bios.boardManufacturer=" + Enc(profile.Bios.BoardManufacturer));
            builder.AppendLine("bios.boardProduct=" + Enc(profile.Bios.BoardProduct));
            builder.AppendLine("bios.boardSerial=" + Enc(profile.Bios.BoardSerialNumber));
            builder.AppendLine("bios.vendor=" + Enc(profile.Bios.BiosVendor));
            builder.AppendLine("bios.biosVersion=" + Enc(profile.Bios.BiosVersion));
            builder.AppendLine("bios.biosDate=" + Enc(profile.Bios.BiosReleaseDate));
            builder.AppendLine("bios.versionList=" + Enc(string.Join("\u0001", profile.Bios.BiosVersionList ?? new string[0])));
            foreach (MacEntry mac in profile.Macs)
            {
                builder.AppendLine("mac=" + Enc(mac.AdapterGuid) + "|" + Enc(mac.AdapterName)
                    + "|" + Enc(mac.Mac) + "|" + Enc(mac.OriginalMac));
            }
            File.WriteAllText(_profilePath, builder.ToString(), Encoding.UTF8);
        }

        // --- backup ---------------------------------------------------------

        private static Backup LoadBackup()
        {
            var backup = new Backup();
            backup.Created = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
            if (!File.Exists(_backupPath)) return backup;

            foreach (string line in File.ReadAllLines(_backupPath))
            {
                int split = line.IndexOf('=');
                if (split <= 0) continue;
                string key = line.Substring(0, split);
                string value = line.Substring(split + 1);

                if (key == "reg")
                {
                    string[] parts = value.Split('|');
                    if (parts.Length >= 5)
                    {
                        backup.Registry.Add(new RegBackup
                        {
                            Path = Dec(parts[0]),
                            Name = Dec(parts[1]),
                            Kind = parts[2],
                            Existed = parts[3] == "1",
                            Payload = parts[4]
                        });
                    }
                }
                else if (key == "smb")
                {
                    backup.SmbiosBlob = Convert.FromBase64String(value);
                }
                else if (key == "vol")
                {
                    string[] parts = value.Split('|');
                    if (parts.Length >= 2)
                    {
                        backup.VolumeDrive = Dec(parts[0]);
                        ulong serial;
                        if (ulong.TryParse(parts[1], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out serial))
                            backup.VolumeSerial = serial;
                    }
                }
            }
            return backup;
        }

        private static void SaveBackup(Backup backup)
        {
            var builder = new StringBuilder();
            builder.AppendLine("created=" + Enc(backup.Created));
            foreach (RegBackup entry in backup.Registry)
            {
                builder.AppendLine("reg=" + Enc(entry.Path) + "|" + Enc(entry.Name) + "|"
                    + entry.Kind + "|" + (entry.Existed ? "1" : "0") + "|" + entry.Payload);
            }
            if (backup.SmbiosBlob != null)
                builder.AppendLine("smb=" + Convert.ToBase64String(backup.SmbiosBlob));
            if (backup.VolumeDrive != null)
                builder.AppendLine("vol=" + Enc(backup.VolumeDrive) + "|" + backup.VolumeSerial.ToString("X16"));
            File.WriteAllText(_backupPath, builder.ToString(), Encoding.UTF8);
        }

        // --- registry primitives -------------------------------------------

        private static RegistryKey RootFor(string path, out string subKey)
        {
            if (path.StartsWith("HKLM\\", StringComparison.OrdinalIgnoreCase))
            { subKey = path.Substring(5); return Registry.LocalMachine; }
            if (path.Equals("HKLM", StringComparison.OrdinalIgnoreCase))
            { subKey = ""; return Registry.LocalMachine; }
            if (path.StartsWith("HKCU\\", StringComparison.OrdinalIgnoreCase))
            { subKey = path.Substring(5); return Registry.CurrentUser; }
            if (path.Equals("HKCU", StringComparison.OrdinalIgnoreCase))
            { subKey = ""; return Registry.CurrentUser; }
            if (path.StartsWith("HKCR\\", StringComparison.OrdinalIgnoreCase))
            { subKey = path.Substring(5); return Registry.ClassesRoot; }
            throw new ArgumentException("unsupported hive: " + path);
        }

        private static object GetRegValue(string path, string name)
        {
            string subKey;
            RegistryKey root = RootFor(path, out subKey);
            using (RegistryKey key = string.IsNullOrEmpty(subKey) ? root : root.OpenSubKey(subKey, false))
            {
                if (key == null) return null;
                return key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            }
        }

        private static void SetReg(string path, string name, object value, RegistryValueKind kind)
        {
            string subKey;
            RegistryKey root = RootFor(path, out subKey);
            using (RegistryKey key = root.CreateSubKey(subKey))
            {
                if (key == null) throw new IOException("cannot open " + path);
                key.SetValue(name, value, kind);
            }
        }

        private static void DeleteRegValue(string path, string name)
        {
            string subKey;
            RegistryKey root = RootFor(path, out subKey);
            using (RegistryKey key = root.OpenSubKey(subKey, true))
            {
                if (key != null) key.DeleteValue(name, false);
            }
        }

        private static bool RegEquals(string path, string name, object value)
        {
            object current = GetRegValue(path, name);
            if (current == null) return false;
            if (current is string[] && value is string[])
                return string.Join("\u0001", (string[])current) == string.Join("\u0001", (string[])value);
            if (current is byte[] && value is byte[])
                return Convert.ToBase64String((byte[])current) == Convert.ToBase64String((byte[])value);
            return string.Equals(Convert.ToString(current, CultureInfo.InvariantCulture),
                                 Convert.ToString(value, CultureInfo.InvariantCulture),
                                 StringComparison.Ordinal);
        }

        private static string DescribeValue(object value)
        {
            if (value == null) return "(null)";
            if (value is string[]) return string.Join(" / ", (string[])value);
            if (value is byte[]) return "<" + ((byte[])value).Length + " bytes>";
            return Convert.ToString(value, CultureInfo.InvariantCulture);
        }

        private static void RecordBackup(Backup backup, string path, string name)
        {
            foreach (RegBackup existing in backup.Registry)
            {
                if (string.Equals(existing.Path, path, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(existing.Name, name, StringComparison.OrdinalIgnoreCase))
                    return;
            }

            string subKey;
            RegistryKey root = RootFor(path, out subKey);
            using (RegistryKey key = string.IsNullOrEmpty(subKey) ? root : root.OpenSubKey(subKey, false))
            {
                if (key == null)
                {
                    backup.Registry.Add(new RegBackup
                    {
                        Path = path, Name = name, Kind = "String", Existed = false, Payload = ""
                    });
                }
                else
                {
                    object value = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                    if (value == null)
                    {
                        backup.Registry.Add(new RegBackup
                        {
                            Path = path, Name = name, Kind = "String", Existed = false, Payload = ""
                        });
                    }
                    else
                    {
                        RegistryValueKind kind = key.GetValueKind(name);
                        backup.Registry.Add(new RegBackup
                        {
                            Path = path,
                            Name = name,
                            Kind = kind.ToString(),
                            Existed = true,
                            Payload = EncodeRegPayload(value, kind)
                        });
                    }
                }
            }
            SaveBackup(backup);
        }

        private static string EncodeRegPayload(object value, RegistryValueKind kind)
        {
            if (kind == RegistryValueKind.Binary)
                return Convert.ToBase64String((byte[])value);
            if (kind == RegistryValueKind.MultiString)
                return Enc(string.Join("\u0001", (string[])value));
            if (kind == RegistryValueKind.DWord)
                return Enc(Convert.ToInt64(value, CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture));
            if (kind == RegistryValueKind.QWord)
                return Enc(Convert.ToUInt64(value, CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture));
            return Enc(Convert.ToString(value, CultureInfo.InvariantCulture));
        }

        private static object DecodeRegPayload(string kind, string payload)
        {
            RegistryValueKind parsed = (RegistryValueKind)Enum.Parse(typeof(RegistryValueKind), kind);
            switch (parsed)
            {
                case RegistryValueKind.Binary:
                    return Convert.FromBase64String(payload);
                case RegistryValueKind.MultiString:
                    return Dec(payload).Split(new string[] { "\u0001" }, StringSplitOptions.None);
                case RegistryValueKind.DWord:
                    return (int)long.Parse(Dec(payload), CultureInfo.InvariantCulture);
                case RegistryValueKind.QWord:
                    return long.Parse(Dec(payload), CultureInfo.InvariantCulture);
                default:
                    return Dec(payload);
            }
        }

        // --- apply ----------------------------------------------------------

        private static int Apply()
        {
            string exe = ResolveTarget(_opts.TargetPath);
            if (exe == null) { Pause(); return 2; }

            Step("target: " + exe);

            KillExitLag();

            Backup backup = LoadBackup();
            Profile profile = LoadProfile();

            if (_opts.ForceNew || profile == null)
            {
                profile = CreateProfile(profile);
                SaveProfile(profile);
                Ok("new identity " + ProfileHash(profile));
            }
            else
            {
                Ok("stored identity " + ProfileHash(profile));
            }

            Console.WriteLine();

            if (!_opts.SkipRegistry) { Step("registry identifiers"); ApplyRegistry(profile, backup); }
            if (!_opts.SkipSmbios) { Console.WriteLine(); Step("smbios cache"); ApplySmbios(profile, backup); }
            if (!_opts.SkipVolume) { Console.WriteLine(); Step("volume serial"); ApplyVolume(profile, backup, exe); }
            if (!_opts.SkipNetwork) { Console.WriteLine(); Step("network adapters"); ApplyNetwork(profile, backup); }
            if (!_opts.SkipState) { Console.WriteLine(); Step("exitlag state"); ClearState(exe); }

            SaveProfile(profile);
            SaveBackup(backup);

            Console.WriteLine();
            Step("summary");
            Ok("identity " + ProfileHash(profile));
            Ok("machine guid " + profile.MachineGuid);
            Ok("product id " + profile.ProductId);
            Ok("volume " + profile.VolumeSerial64);
            foreach (MacEntry mac in profile.Macs) Ok("nic " + mac.AdapterName + " = " + mac.Mac);
            Note("originals " + _backupPath);
            Note("rollback: ExitLagSpoofer.exe -restore");

            if (!_opts.NoLaunch)
            {
                Console.WriteLine();
                Thread.Sleep(400);
                Launch(exe);
            }

            if (_opts.Reboot)
            {
                Note("rebooting");
                try { Process.Start("shutdown", "/r /t 5 /c \"ExitLagSpoofer: new hardware identity\""); }
                catch (Exception ex) { Warn("reboot failed: " + ex.Message); }
            }
            else
            {
                Note("reboot recommended: smbios cache, volatile HARDWARE keys and a locked system volume need one");
            }

            Pause();
            return 0;
        }

        private static string ResolveTarget(string target)
        {
            if (string.IsNullOrEmpty(target))
            {
                using (var dialog = new OpenFileDialog())
                {
                    dialog.Title = "Select ExitLag.exe";
                    dialog.Filter = "ExitLag (ExitLag.exe)|ExitLag.exe|Executables (*.exe)|*.exe|All files (*.*)|*.*";
                    dialog.CheckFileExists = true;
                    string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                    string guess = Path.Combine(programFiles, "ExitLag");
                    if (Directory.Exists(guess)) dialog.InitialDirectory = guess;
                    if (dialog.ShowDialog() != DialogResult.OK) return null;
                    target = dialog.FileName;
                }
            }

            if (Directory.Exists(target))
            {
                string candidate = Path.Combine(target, "ExitLag.exe");
                if (File.Exists(candidate)) return candidate;
                Err("ExitLag.exe not found in " + target);
                return null;
            }
            if (!File.Exists(target)) { Err("path not found: " + target); return null; }
            return target;
        }

        private static void KillExitLag()
        {
            int count = 0;
            foreach (Process process in Process.GetProcessesByName("ExitLag"))
            {
                try { process.Kill(); process.WaitForExit(4000); count++; }
                catch { }
            }
            if (count > 0)
            {
                Thread.Sleep(600);
                Ok("stopped " + count + " running ExitLag process(es)");
            }
        }

        private static void ApplyRegistry(Profile profile, Backup backup)
        {
            BiosProfile bios = profile.Bios;
            var items = new List<RegItem>();
            items.Add(new RegItem(@"HKLM\SOFTWARE\Microsoft\Cryptography", "MachineGuid", RegistryValueKind.String, profile.MachineGuid));
            items.Add(new RegItem(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductId", RegistryValueKind.String, profile.ProductId));
            items.Add(new RegItem(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "InstallDate", RegistryValueKind.DWord, profile.InstallDate));

            string hardwareBios = @"HKLM\HARDWARE\DESCRIPTION\System\BIOS";
            items.Add(new RegItem(hardwareBios, "SystemManufacturer", RegistryValueKind.String, bios.SystemManufacturer));
            items.Add(new RegItem(hardwareBios, "SystemProductName", RegistryValueKind.String, bios.SystemProductName));
            items.Add(new RegItem(hardwareBios, "SystemVersion", RegistryValueKind.String, bios.SystemVersion));
            items.Add(new RegItem(hardwareBios, "SystemSerialNumber", RegistryValueKind.String, bios.SystemSerialNumber));
            items.Add(new RegItem(hardwareBios, "SystemSKU", RegistryValueKind.String, bios.SystemSku));
            items.Add(new RegItem(hardwareBios, "SystemFamily", RegistryValueKind.String, bios.SystemFamily));
            items.Add(new RegItem(hardwareBios, "BaseBoardManufacturer", RegistryValueKind.String, bios.BoardManufacturer));
            items.Add(new RegItem(hardwareBios, "BaseBoardProduct", RegistryValueKind.String, bios.BoardProduct));
            items.Add(new RegItem(hardwareBios, "BaseBoardSerialNumber", RegistryValueKind.String, bios.BoardSerialNumber));
            items.Add(new RegItem(hardwareBios, "BIOSVendor", RegistryValueKind.String, bios.BiosVendor));
            items.Add(new RegItem(hardwareBios, "BIOSVersion", RegistryValueKind.String, bios.BiosVersion));
            items.Add(new RegItem(hardwareBios, "BIOSReleaseDate", RegistryValueKind.String, bios.BiosReleaseDate));
            items.Add(new RegItem(@"HKLM\HARDWARE\DESCRIPTION\System", "SystemBiosVersion", RegistryValueKind.MultiString, bios.BiosVersionList));
            items.Add(new RegItem(@"HKLM\HARDWARE\DESCRIPTION\System", "SystemBiosDate", RegistryValueKind.String, bios.BiosReleaseDate));

            string systemInformation = @"HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation";
            items.Add(new RegItem(systemInformation, "SystemManufacturer", RegistryValueKind.String, bios.SystemManufacturer));
            items.Add(new RegItem(systemInformation, "SystemProductName", RegistryValueKind.String, bios.SystemProductName));
            items.Add(new RegItem(systemInformation, "SystemVersion", RegistryValueKind.String, bios.SystemVersion));
            items.Add(new RegItem(systemInformation, "SystemSerialNumber", RegistryValueKind.String, bios.SystemSerialNumber));
            items.Add(new RegItem(systemInformation, "SystemSKU", RegistryValueKind.String, bios.SystemSku));
            items.Add(new RegItem(systemInformation, "SystemFamily", RegistryValueKind.String, bios.SystemFamily));
            items.Add(new RegItem(systemInformation, "BaseBoardManufacturer", RegistryValueKind.String, bios.BoardManufacturer));
            items.Add(new RegItem(systemInformation, "BaseBoardProduct", RegistryValueKind.String, bios.BoardProduct));
            items.Add(new RegItem(systemInformation, "BaseBoardSerialNumber", RegistryValueKind.String, bios.BoardSerialNumber));
            items.Add(new RegItem(systemInformation, "BIOSVersion", RegistryValueKind.String, bios.BiosVersion));
            items.Add(new RegItem(systemInformation, "BIOSReleaseDate", RegistryValueKind.String, bios.BiosReleaseDate));

            foreach (RegItem item in items)
            {
                try
                {
                    if (RegEquals(item.Path, item.Name, item.Value))
                    {
                        Note(item.Name + " unchanged");
                        continue;
                    }
                    RecordBackup(backup, item.Path, item.Name);
                    SetReg(item.Path, item.Name, item.Value, item.Kind);
                    Ok(item.Name + " = " + DescribeValue(item.Value));
                }
                catch (Exception ex)
                {
                    Warn(item.Name + " failed: " + ex.Message);
                }
            }
        }

        private sealed class RegItem
        {
            public readonly string Path;
            public readonly string Name;
            public readonly RegistryValueKind Kind;
            public readonly object Value;

            public RegItem(string path, string name, RegistryValueKind kind, object value)
            {
                Path = path;
                Name = name;
                Kind = kind;
                Value = value;
            }
        }

        private static void ApplySmbios(Profile profile, Backup backup)
        {
            try
            {
                byte[] blob = ReadSmbiosBlob();
                if (blob == null) { Warn("SMBiosData not found, skipping"); return; }

                if (backup.SmbiosBlob == null)
                {
                    backup.SmbiosBlob = blob;
                    SaveBackup(backup);
                }

                byte[] patched = (byte[])blob.Clone();
                if (!Native.PatchSmbiosUuid(patched, profile.SmbiosUuid))
                {
                    Warn("type 1 structure not found, skipping");
                    return;
                }

                WriteSmbiosBlob(patched);
                Ok("uuid " + Hex(profile.SmbiosUuid));
                Note("the WMI cache can hold the old copy until the machine reboots");
            }
            catch (Exception ex)
            {
                Warn("smbios patch skipped: " + ex.Message);
            }
        }

        private static byte[] ReadSmbiosBlob()
        {
            using (RegistryKey key = Registry.LocalMachine.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Services\mssmbios\Data", false))
            {
                if (key == null) return null;
                return key.GetValue("SMBiosData") as byte[];
            }
        }

        private static void WriteSmbiosBlob(byte[] blob)
        {
            using (RegistryKey key = Registry.LocalMachine.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Services\mssmbios\Data", true))
            {
                if (key == null) throw new IOException("mssmbios data key not writable");
                key.SetValue("SMBiosData", blob, RegistryValueKind.Binary);
            }
        }

        private static void ApplyVolume(Profile profile, Backup backup, string exe)
        {
            string root = Path.GetPathRoot(exe);
            if (string.IsNullOrEmpty(root)) { Warn("cannot resolve volume for " + exe); return; }
            string drive = root.TrimEnd('\\');

            ulong serial;
            if (!ulong.TryParse(profile.VolumeSerial64, NumberStyles.HexNumber,
                                CultureInfo.InvariantCulture, out serial))
            {
                Warn("stored volume serial is malformed");
                return;
            }

            try
            {
                ulong previous = Native.ReadBootSerial(drive);
                if (backup.VolumeDrive == null)
                {
                    backup.VolumeDrive = drive;
                    backup.VolumeSerial = previous;
                    SaveBackup(backup);
                }

                string access;
                ulong oldRead = Native.WriteBootSerial(drive, serial, out access);
                Ok(drive + " boot serial "
                    + (oldRead & 0xFFFFFFFFUL).ToString("X8") + " -> "
                    + (serial & 0xFFFFFFFFUL).ToString("X8")
                    + " (" + access + ")");

                Thread.Sleep(700);
                try
                {
                    string live = Native.ReadApiSerial(drive);
                    string expected = (serial & 0xFFFFFFFFUL).ToString("X8");
                    if (string.Equals(live, expected, StringComparison.OrdinalIgnoreCase))
                        Ok(drive + " reports " + live + " live");
                    else
                        Note(drive + " still reports " + live + ", reboot to remount");
                }
                catch
                {
                    Note("live serial read failed after dismount, reboot to remount");
                }
            }
            catch (Exception ex)
            {
                Warn("volume serial skipped: " + ex.Message);
                Note("the system volume is usually locked while Windows runs; use -skipvolume or target a data volume");
            }
        }

        private static void ApplyNetwork(Profile profile, Backup backup)
        {
            List<NetworkInterface> adapters = PhysicalAdapters();
            if (adapters.Count == 0) { Warn("no physical adapters are up"); return; }

            foreach (NetworkInterface adapter in adapters)
            {
                string guid = adapter.Id;
                MacEntry entry = null;
                foreach (MacEntry candidate in profile.Macs)
                {
                    if (string.Equals(candidate.AdapterGuid, guid, StringComparison.OrdinalIgnoreCase))
                    { entry = candidate; break; }
                }

                if (entry == null)
                {
                    entry = new MacEntry
                    {
                        AdapterGuid = guid,
                        AdapterName = adapter.Name,
                        Mac = NewMac(),
                        OriginalMac = FormatMac(adapter.GetPhysicalAddress())
                    };
                    profile.Macs.Add(entry);
                }
                else if (string.IsNullOrEmpty(entry.Mac))
                {
                    entry.Mac = NewMac();
                    entry.AdapterName = adapter.Name;
                }

                try
                {
                    string classKey = FindAdapterClassKey(guid);
                    if (classKey == null)
                    {
                        Warn(adapter.Name + ": no driver class key, skipped");
                        continue;
                    }

                    string hex = entry.Mac.Replace(":", "").Replace("-", "").ToUpperInvariant();
                    object current = GetRegValue(classKey, "NetworkAddress");
                    if (current == null || !string.Equals(Convert.ToString(current),
                                                           hex, StringComparison.OrdinalIgnoreCase))
                    {
                        RecordBackup(backup, classKey, "NetworkAddress");
                        SetReg(classKey, "NetworkAddress", hex, RegistryValueKind.String);
                    }

                    RunTool("netsh", "interface set interface name=\"" + adapter.Name + "\" admin=disabled");
                    Thread.Sleep(1200);
                    RunTool("netsh", "interface set interface name=\"" + adapter.Name + "\" admin=enabled");
                    Thread.Sleep(2500);
                    EnsureAdapterUp(adapter.Name, guid);

                    string live = LiveMacByGuid(guid);
                    if (string.Equals(live, entry.Mac, StringComparison.OrdinalIgnoreCase))
                        Ok(adapter.Name + " -> " + entry.Mac);
                    else
                        Note(adapter.Name + " -> " + entry.Mac + " (live " + live + ", driver may ignore override)");
                }
                catch (Exception ex)
                {
                    Warn(adapter.Name + " failed: " + ex.Message);
                }
            }
        }

        private static List<NetworkInterface> PhysicalAdapters()
        {
            var result = new List<NetworkInterface>();
            foreach (NetworkInterface adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (adapter.OperationalStatus != OperationalStatus.Up) continue;
                if (adapter.NetworkInterfaceType != NetworkInterfaceType.Ethernet
                    && adapter.NetworkInterfaceType != NetworkInterfaceType.Wireless80211) continue;

                string description = (adapter.Description ?? "").ToLowerInvariant();
                if (description.Contains("virtual") || description.Contains("vmware")
                    || description.Contains("hyper-v") || description.Contains("tap-")
                    || description.Contains("vpn") || description.Contains("loopback")
                    || description.Contains("bluetooth") || description.Contains("wsl")
                    || description.Contains("docker") || description.Contains("wi-fi direct")
                    || description.Contains("microsoft wi-fi")) continue;

                try
                {
                    if (adapter.GetPhysicalAddress().GetAddressBytes().Length != 6) continue;
                }
                catch { continue; }

                result.Add(adapter);
            }
            return result;
        }

        private static string FindAdapterClassKey(string guid)
        {
            const string classRoot = @"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";
            using (RegistryKey root = Registry.LocalMachine.OpenSubKey(classRoot, false))
            {
                if (root == null) return null;
                foreach (string name in root.GetSubKeyNames())
                {
                    if (name.Length != 4) continue;
                    bool digits = true;
                    foreach (char c in name) if (!char.IsDigit(c)) { digits = false; break; }
                    if (!digits) continue;

                    using (RegistryKey key = root.OpenSubKey(name, false))
                    {
                        if (key == null) continue;
                        string instance = key.GetValue("NetCfgInstanceId") as string;
                        if (string.Equals(instance, guid, StringComparison.OrdinalIgnoreCase))
                            return @"HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}\" + name;
                    }
                }
            }
            return null;
        }

        private static string LiveMacByGuid(string guid)
        {
            foreach (NetworkInterface adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (string.Equals(adapter.Id, guid, StringComparison.OrdinalIgnoreCase))
                    return FormatMac(adapter.GetPhysicalAddress());
            }
            return "?";
        }

        private static bool IsAdapterUp(string guid)
        {
            foreach (NetworkInterface adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (!string.Equals(adapter.Id, guid, StringComparison.OrdinalIgnoreCase)) continue;
                return adapter.OperationalStatus == OperationalStatus.Up;
            }
            return false;
        }

        // If netsh left the adapter disabled, force it back up with the NetAdapter
        // cmdlets before anything else touches the machine.
        private static void EnsureAdapterUp(string name, string guid)
        {
            if (IsAdapterUp(guid)) return;
            string escaped = name.Replace("'", "''");
            RunTool("powershell.exe", "-NoProfile -ExecutionPolicy Bypass -Command \"Enable-NetAdapter -Name '"
                + escaped + "' -Confirm:$false\"");
            Thread.Sleep(2500);
            if (IsAdapterUp(guid)) Note(name + " re-enabled via NetAdapter fallback");
            else Warn(name + " is still down, run: Enable-NetAdapter -Name \"" + name + "\"");
        }

        // --- exitlag state --------------------------------------------------

        private static void ClearState(string exe)
        {
            string installDir = Path.GetDirectoryName(exe);
            string stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
            string backupDir = Path.Combine(_baseDir, "backup", "exitlag-" + stamp);
            var manifest = new StringBuilder();
            bool anything = false;

            string[] roots = new string[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
            };

            foreach (string root in roots)
            {
                if (string.IsNullOrEmpty(root) || !Directory.Exists(root)) continue;
                foreach (string directory in Directory.GetDirectories(root))
                {
                    string leaf = Path.GetFileName(directory);
                    if (leaf == null || !leaf.StartsWith("exitlag", StringComparison.OrdinalIgnoreCase)) continue;

                    string destination = Path.Combine(backupDir, leaf);
                    try
                    {
                        CopyDirectory(directory, destination);
                    }
                    catch (Exception ex)
                    {
                        Warn("backup failed for " + directory + ": " + ex.Message);
                        continue;
                    }

                    manifest.AppendLine("app|" + Enc(directory) + "|" + Enc(destination));
                    Ok("backed up " + directory);
                    anything = true;

                    foreach (string file in Directory.GetFiles(directory, "*", SearchOption.AllDirectories))
                    {
                        string name = Path.GetFileName(file);
                        if (!IdentityFileRegex.IsMatch(name)) continue;
                        try
                        {
                            File.Delete(file);
                            Note("removed " + file);
                        }
                        catch (Exception ex)
                        {
                            Warn("could not remove " + name + ": " + ex.Message);
                        }
                    }
                }
            }

            foreach (string key in new string[]
            {
                @"HKCU\Software\ExitLag"
            })
            {
                if (!RegistryKeyExists(key)) continue;

                Directory.CreateDirectory(backupDir);
                string regFile = Path.Combine(backupDir,
                    key.Replace('\\', '_').Replace(':', '_') + ".reg");
                RunTool("reg.exe", "export \"" + key + "\" \"" + regFile + "\" /y");
                if (File.Exists(regFile))
                {
                    manifest.AppendLine("reg|" + Enc(regFile));
                    anything = true;
                }

                DeleteRegistryTree(key);
                Ok("removed " + key);
            }

            if (!string.IsNullOrEmpty(installDir) && Directory.Exists(installDir))
            {
                foreach (string file in Directory.GetFiles(installDir))
                {
                    string name = Path.GetFileName(file);
                    if (name == null) continue;
                    if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                        || name.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)) continue;
                    if (!Regex.IsMatch(name, @"device|hwid|machine|fingerprint|trial|\.lic$",
                                       RegexOptions.IgnoreCase)) continue;

                    Directory.CreateDirectory(backupDir);
                    try { File.Copy(file, Path.Combine(backupDir, name), true); }
                    catch { }
                    try
                    {
                        File.Delete(file);
                        Note("removed " + name);
                        anything = true;
                    }
                    catch { }
                }
            }

            // ExitLag keeps the encrypted auth token (and the account email) in
            // %LOCALAPPDATA%\ExitLag\storage.db. Default build preserves it so the
            // account stays logged in across a hardware reset; -wipestate drops it.
            if (_opts.WipeState)
            {
                string database = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "ExitLag", "storage.db");
                if (File.Exists(database))
                {
                    try
                    {
                        BackupFile(database, backupDir, manifest);
                        anything = true;
                    }
                    catch (Exception ex)
                    {
                        Warn("could not wipe storage.db: " + ex.Message);
                    }
                }
            }

            if (anything)
            {
                Directory.CreateDirectory(backupDir);
                File.WriteAllText(Path.Combine(backupDir, "restore.txt"), manifest.ToString(), Encoding.UTF8);
                Ok("state backed up to " + backupDir);
            }
            else
            {
                Note("no ExitLag state found to clear");
            }
        }

        private static bool RegistryKeyExists(string path)
        {
            string subKey;
            RegistryKey root = RootFor(path, out subKey);
            using (RegistryKey key = root.OpenSubKey(subKey, false)) return key != null;
        }

        private static void DeleteRegistryTree(string path)
        {
            string subKey;
            RegistryKey root = RootFor(path, out subKey);
            if (path.StartsWith("HKCU", StringComparison.OrdinalIgnoreCase))
                Registry.CurrentUser.DeleteSubKeyTree(subKey, false);
            else
                Registry.LocalMachine.DeleteSubKeyTree(subKey, false);
        }

        private static void RestoreState()
        {
            string root = Path.Combine(_baseDir, "backup");
            if (!Directory.Exists(root)) return;

            string[] directories = Directory.GetDirectories(root);
            if (directories.Length == 0) return;
            Array.Sort(directories);
            string latest = directories[directories.Length - 1];
            string manifestPath = Path.Combine(latest, "restore.txt");
            if (!File.Exists(manifestPath)) return;

            foreach (string line in File.ReadAllLines(manifestPath))
            {
                if (line.StartsWith("app|"))
                {
                    string[] parts = line.Split('|');
                    if (parts.Length < 3) continue;
                    string original = Dec(parts[1]);
                    string saved = Dec(parts[2]);
                    if (!Directory.Exists(saved)) continue;
                    try
                    {
                        CopyDirectory(saved, original);
                        Ok("app data restored: " + original);
                    }
                    catch (Exception ex)
                    {
                        Warn("app data restore failed: " + ex.Message);
                    }
                }
                else if (line.StartsWith("reg|"))
                {
                    string[] parts = line.Split('|');
                    if (parts.Length < 2) continue;
                    string regFile = Dec(parts[1]);
                    if (!File.Exists(regFile)) continue;
                    RunTool("reg.exe", "import \"" + regFile + "\"");
                    Ok("hive restored: " + Path.GetFileName(regFile));
                }
                else if (line.StartsWith("file|"))
                {
                    string[] parts = line.Split('|');
                    if (parts.Length < 3) continue;
                    string original = Dec(parts[1]);
                    string saved = Dec(parts[2]);
                    if (!File.Exists(saved)) continue;
                    try
                    {
                        Directory.CreateDirectory(Path.GetDirectoryName(original));
                        File.Copy(saved, original, true);
                        Ok("file restored: " + original);
                    }
                    catch (Exception ex)
                    {
                        Warn("file restore failed: " + ex.Message);
                    }
                }
            }
        }

        // --- restore --------------------------------------------------------

        private static void Restore()
        {
            Step("restore");

            Backup backup = LoadBackup();

            if (backup.VolumeDrive != null)
            {
                try
                {
                    string access;
                    Native.WriteBootSerial(backup.VolumeDrive, backup.VolumeSerial, out access);
                    Ok("volume " + backup.VolumeDrive + " serial restored");
                }
                catch (Exception ex)
                {
                    Warn("volume restore failed: " + ex.Message);
                }
            }
            else Note("no volume backup");

            if (backup.SmbiosBlob != null)
            {
                try
                {
                    WriteSmbiosBlob(backup.SmbiosBlob);
                    Ok("SMBiosData restored");
                }
                catch (Exception ex)
                {
                    Warn("smbios restore failed: " + ex.Message);
                }
            }

            if (backup.Registry.Count == 0) Note("no registry backup");
            foreach (RegBackup entry in backup.Registry)
            {
                try
                {
                    if (entry.Existed)
                    {
                        object value = DecodeRegPayload(entry.Kind, entry.Payload);
                        RegistryValueKind kind = (RegistryValueKind)Enum.Parse(typeof(RegistryValueKind), entry.Kind);
                        SetReg(entry.Path, entry.Name, value, kind);
                        Ok("restored " + entry.Name);
                    }
                    else
                    {
                        DeleteRegValue(entry.Path, entry.Name);
                        Ok("removed " + entry.Name);
                    }
                }
                catch (Exception ex)
                {
                    Warn("restore failed for " + entry.Name + ": " + ex.Message);
                }
            }

            foreach (NetworkInterface adapter in PhysicalAdapters())
            {
                try
                {
                    RunTool("netsh", "interface set interface name=\"" + adapter.Name + "\" admin=disabled");
                    Thread.Sleep(800);
                    RunTool("netsh", "interface set interface name=\"" + adapter.Name + "\" admin=enabled");
                    Thread.Sleep(1200);
                    EnsureAdapterUp(adapter.Name, adapter.Id);
                }
                catch { }
            }

            RestoreState();

            Console.WriteLine();
            Ok("restore complete");
            Note("reboot to repopulate volatile HARDWARE keys and the mounted volume cache");
        }

        // --- inspect --------------------------------------------------------

        private static void Verify()
        {
            Step("live values");

            string machineGuid = Convert.ToString(GetRegValue(
                @"HKLM\SOFTWARE\Microsoft\Cryptography", "MachineGuid"));
            string productId = Convert.ToString(GetRegValue(
                @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductId"));
            string biosSerial = Convert.ToString(GetRegValue(
                @"HKLM\HARDWARE\DESCRIPTION\System\BIOS", "SystemSerialNumber"));

            byte[] blob = ReadSmbiosBlob();
            byte[] uuid = null;
            if (blob != null) Native.TryGetSmbiosUuid(blob, out uuid);

            Console.WriteLine("  machine guid : " + machineGuid);
            Console.WriteLine("  product id   : " + productId);
            Console.WriteLine("  bios serial  : " + biosSerial);
            Console.WriteLine("  smbios uuid  : " + (uuid != null ? Hex(uuid) : "?"));

            foreach (DriveInfo drive in DriveInfo.GetDrives())
            {
                if (drive.DriveType != DriveType.Fixed || !drive.IsReady) continue;
                string letter = drive.Name.TrimEnd('\\');
                try
                {
                    string serial = Native.ReadApiSerial(letter);
                    Console.WriteLine("  volume " + letter.PadRight(5) + " : " + serial);
                }
                catch { Console.WriteLine("  volume " + letter.PadRight(5) + " : ?"); }
            }

            foreach (NetworkInterface adapter in PhysicalAdapters())
            {
                Console.WriteLine("  nic " + adapter.Name.PadRight(18) + " : "
                    + FormatMac(adapter.GetPhysicalAddress()));
            }

            Profile profile = LoadProfile();
            Console.WriteLine();
            if (profile == null)
            {
                Warn("no stored identity yet");
                return;
            }

            Step("expected");
            Console.WriteLine("  machine guid : " + profile.MachineGuid);
            Console.WriteLine("  product id   : " + profile.ProductId);
            Console.WriteLine("  bios serial  : " + profile.Bios.SystemSerialNumber);
            Console.WriteLine("  smbios uuid  : " + Hex(profile.SmbiosUuid));
            Console.WriteLine("  volume       : " + profile.VolumeSerial64);
            foreach (MacEntry mac in profile.Macs)
                Console.WriteLine("  nic " + (mac.AdapterName ?? "?").PadRight(18) + " : " + mac.Mac);
            Console.WriteLine();
            Ok("profile " + ProfileHash(profile));
        }

        private static void ShowProfile()
        {
            Profile profile = LoadProfile();
            if (profile == null)
            {
                Warn("no identity stored yet");
            }
            else
            {
                Step("identity " + ProfileHash(profile));
                Console.WriteLine("  created      : " + profile.Created);
                Console.WriteLine("  machine guid : " + profile.MachineGuid);
                Console.WriteLine("  product id   : " + profile.ProductId);
                Console.WriteLine("  install date : " + profile.InstallDate);
                Console.WriteLine("  volume       : " + profile.VolumeSerial64);
                Console.WriteLine("  smbios uuid  : " + Hex(profile.SmbiosUuid));
                Console.WriteLine("  bios vendor  : " + profile.Bios.BiosVendor);
                Console.WriteLine("  bios version : " + profile.Bios.BiosVersion);
                Console.WriteLine("  board        : " + profile.Bios.BoardManufacturer + " " + profile.Bios.BoardProduct);
                Console.WriteLine("  serial       : " + profile.Bios.SystemSerialNumber);
                foreach (MacEntry mac in profile.Macs)
                    Console.WriteLine("  nic          : " + mac.AdapterName + " = " + mac.Mac);
            }

            Console.WriteLine();
            if (!File.Exists(_backupPath))
            {
                Note("no backup yet");
                return;
            }

            Backup backup = LoadBackup();
            Step("backup manifest");
            Console.WriteLine("  created      : " + backup.Created);
            Console.WriteLine("  registry     : " + backup.Registry.Count + " values");
            Console.WriteLine("  smbios       : " + (backup.SmbiosBlob != null ? "saved" : "none"));
            Console.WriteLine("  volume       : " + (backup.VolumeDrive != null
                ? backup.VolumeDrive + " " + backup.VolumeSerial.ToString("X16") : "none"));
            Console.WriteLine();
            Note("store: " + _baseDir);
        }

        // --- launch ---------------------------------------------------------

        private static void Launch(string exe)
        {
            try
            {
                if (!_opts.ElevatedLaunch)
                {
                    var shell = new ProcessStartInfo();
                    shell.FileName = "explorer.exe";
                    shell.Arguments = "\"" + exe + "\"";
                    shell.UseShellExecute = true;
                    Process.Start(shell);
                    Ok("launched at user integrity: " + exe);
                    return;
                }
            }
            catch { }

            var direct = new ProcessStartInfo();
            direct.FileName = exe;
            direct.WorkingDirectory = Path.GetDirectoryName(exe);
            direct.UseShellExecute = true;
            Process.Start(direct);
            Ok("launched: " + exe);
        }

        // --- shell helpers --------------------------------------------------

        private static void CopyDirectory(string source, string destination)
        {
            Directory.CreateDirectory(destination);
            foreach (string file in Directory.GetFiles(source))
                File.Copy(file, Path.Combine(destination, Path.GetFileName(file)), true);
            foreach (string directory in Directory.GetDirectories(source))
                CopyDirectory(directory, Path.Combine(destination, Path.GetFileName(directory)));
        }

        private static void BackupFile(string file, string backupDir, StringBuilder manifest)
        {
            Directory.CreateDirectory(backupDir);
            string destination = Path.Combine(backupDir, Path.GetFileName(file));
            File.Copy(file, destination, true);
            manifest.AppendLine("file|" + Enc(file) + "|" + Enc(destination));
            File.Delete(file);
            Note("removed " + file);
        }

        private static int RunTool(string file, string arguments)
        {
            try
            {
                var start = new ProcessStartInfo(file, arguments);
                start.UseShellExecute = false;
                start.CreateNoWindow = true;
                start.RedirectStandardOutput = true;
                start.RedirectStandardError = true;
                using (Process process = Process.Start(start))
                {
                    if (process == null) return -1;
                    process.StandardOutput.ReadToEnd();
                    process.StandardError.ReadToEnd();
                    if (!process.WaitForExit(20000))
                    {
                        try { process.Kill(); } catch { }
                        return -1;
                    }
                    return process.ExitCode;
                }
            }
            catch { return -1; }
        }
    }
}
