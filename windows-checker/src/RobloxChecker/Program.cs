using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Principal;
using RobloxChecker.Core.Analysis;
using RobloxChecker.Core.Config;
using RobloxChecker.Core.Report;
using RobloxChecker.Core.Session;
using RobloxChecker.Simulation;
using RobloxChecker.Windows;

namespace RobloxChecker;

internal static class Program
{
    private const string Version = "0.5.0-rc.1";
    internal const string BuildStatus = "KANDIDAT PENGUJIAN WINDOWS — belum tervalidasi untuk penggunaan pada pemain";

    private sealed class Args
    {
        public CheckerMode Mode = CheckerMode.Basic;
        public TimeSpan? Duration;
        public string? Output;
        public string? ConfigPath;
        public string? IndicatorsPath;
        public string? BaselinePath;
        public bool Yes;
        public string? Participant;
        public bool Simulate;
        public bool Help;
        public bool ShowVersion;
        public List<string> ValidationDirs = [];
    }

    private static async Task<int> Main(string[] argv)
    {
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        Args args;
        try { args = Parse(argv); }
        catch (ArgumentException e)
        {
            Console.Error.WriteLine("Argumen tidak valid: " + e.Message);
            PrintHelp();
            return 64;
        }
        if (args.Help) { PrintHelp(); return 0; }
        if (args.ShowVersion) { Console.WriteLine($"RobloxChecker {Version} — {BuildStatus}"); return 0; }

        if (!OperatingSystem.IsWindows() && !args.Simulate)
        {
            Console.Error.WriteLine("Checker ini hanya untuk Windows 10/11 64-bit. Di OS lain hanya --simulate yang tersedia.");
            return 2;
        }

        var baseDir = AppContext.BaseDirectory;
        var config = CheckerConfig.Load(args.ConfigPath ?? Path.Combine(baseDir, "checker.config.json"), out var configWarnings);
        var indicators = IndicatorSet.Load(args.IndicatorsPath ?? Path.Combine(baseDir, "indicators.json"), out var indicatorWarnings);
        var baseline = TrustedBaseline.Load(args.BaselinePath, out var baselineStatus);

        Console.WriteLine($"Roblox Checker {Version} — mode {args.Mode}{(args.Simulate ? " (SIMULASI)" : "")}");
        Console.WriteLine("STATUS BUILD: " + BuildStatus);
        Console.WriteLine("Cakupan pemeriksaan:");
        foreach (var line in CheckerSession.ScopeText(args.Mode)) Console.WriteLine("  - " + line);
        Console.WriteLine("Semua data tetap lokal. Tidak ada upload/telemetry. Tidak mengambil password, token, cookie, clipboard, screenshot, chat, atau dokumen.");
        Console.WriteLine("Checker tidak menghapus file, menutup aplikasi, mengubah registry, memasang Sysmon/driver/service, atau mematikan antivirus/anti-cheat.");
        Console.WriteLine("Laporan .txt dapat diedit pemilik PC dan bukan bukti yang tahan manipulasi.");
        if (!args.Yes && !Console.IsInputRedirected)
        {
            while (string.IsNullOrWhiteSpace(args.Participant))
            {
                Console.Write("Nama/username peserta (tanda setuju diperiksa), lalu Enter, atau Ctrl+C untuk batal: ");
                if ((args.Participant = Console.ReadLine()) is null) return 1;
            }
        }

        var tag = args.Simulate ? "SIMULASI" : null;
        var writer = CreateWriter(args.Output, config, tag);
        if (writer is null) return 3;
        Console.WriteLine("Laporan: " + writer.Path);

        using var userCancel = new CancellationTokenSource();
        using var shutdownDone = new ManualResetEventSlim(false);
        var registrations = new List<PosixSignalRegistration>();
        var stopping = 0;
        void OnSignal(PosixSignalContext ctx)
        {
            if (Interlocked.Exchange(ref stopping, 1) == 1) return; // sinyal kedua: biarkan proses berhenti
            ctx.Cancel = true;
            Console.WriteLine("\nMenghentikan sesi secara tertib (menulis ringkasan)...");
            userCancel.Cancel();
            // Jendela ditutup/logoff/shutdown: Windows mengakhiri proses setelah handler kembali (batas ~5 dtk),
            // jadi tunggu ringkasan selesai ditulis di sini, maksimal 4,5 dtk.
            if (ctx.Signal is PosixSignal.SIGHUP or PosixSignal.SIGTERM) shutdownDone.Wait(TimeSpan.FromMilliseconds(4500));
        }
        foreach (var signal in new[] { PosixSignal.SIGINT, PosixSignal.SIGTERM, PosixSignal.SIGHUP, PosixSignal.SIGQUIT })
        {
            try { registrations.Add(PosixSignalRegistration.Create(signal, OnSignal)); }
            catch (PlatformNotSupportedException) { }
        }

        string? dummyRoot = null;
        try
        {
            PlatformServices platform;
            if (args.Simulate)
            {
                dummyRoot = Path.Combine(Path.GetTempPath(), "RobloxChecker_SIMULASI_" + Environment.ProcessId.ToString(CultureInfo.InvariantCulture));
                platform = SimulatedPlatform.Create(dummyRoot, pidReuseAfter: TimeSpan.FromSeconds(25));
            }
            else
            {
                try { platform = BuildWindowsPlatform(config, args.Mode, args.ValidationDirs); }
                catch (ArgumentException e)
                {
                    Console.Error.WriteLine("Argumen tidak valid: " + e.Message);
                    return 64;
                }
            }

            var options = new SessionOptions
            {
                Mode = args.Mode,
                Config = config,
                Indicators = indicators,
                IndicatorWarnings = indicatorWarnings,
                Baseline = baseline,
                BaselineStatus = baselineStatus,
                ConfigWarnings = configWarnings,
                Duration = args.Duration,
                Simulation = args.Simulate,
                ToolVersion = Version,
                BuildStatus = BuildStatus,
                Participant = args.Participant,
            };
            using var session = new CheckerSession(options, platform, writer, Console.WriteLine);
            var result = await session.RunAsync(userCancel.Token);
            Console.WriteLine($"Selesai. Alasan berhenti: {result.StopReason}");
            Console.WriteLine("Laporan: " + result.ReportPath + (result.ReportComplete ? "" : " (TIDAK LENGKAP)"));
            return result.Conclusion switch
            {
                Conclusion.NoIndicatorsInScope => 0,
                Conclusion.IndicationsToReview => 10,
                _ => 11,
            };
        }
        finally
        {
            writer.Dispose();
            shutdownDone.Set();
            if (writer.Failed) Console.Error.WriteLine("ERROR: laporan gagal ditulis: " + writer.FailureReason + ". Logging TIDAK aktif.");
            foreach (var r in registrations) r.Dispose();
            if (dummyRoot is not null)
            {
                try { Directory.Delete(dummyRoot, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            }
        }
    }

    /// <summary>Folder tempat executor biasanya diekstrak. Hanya nama folder yang dibaca (lihat EnvironmentScanner).</summary>
    private static List<(string Path, int Depth)> UserFolderRoots()
    {
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var roots = new List<(string, int)>
        {
            (Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), 2),
            (Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), 2),
            (Path.Combine(profile, "Downloads"), 2),
            (Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), 2),
            (Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), 1),
        };
        foreach (var d in DriveInfo.GetDrives())
        {
            try
            {
                if (d.DriveType == DriveType.Fixed && d.IsReady) roots.Add((d.RootDirectory.FullName, 1));
            }
            catch (IOException) { }
        }
        return roots.Where(r => !string.IsNullOrEmpty(r.Item1)).ToList();
    }

    private static PlatformServices BuildWindowsPlatform(CheckerConfig config, CheckerMode mode, List<string> validationDirs)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var source = new WinProcessSource();
        var inspector = new WinProcessInspector();
        var matcher = new RobloxMatcher(config.RobloxProcessNames);
        var (dirs, roots, note) = InstallLocator.Locate(config, source, inspector, matcher);
        foreach (var v in validationDirs)
        {
            var full = Path.GetFullPath(v);
            if (!Directory.Exists(full)) throw new ArgumentException($"--validation-watch-dir '{full}' tidak ada");
            if (roots.Concat(dirs).Any(r => full.StartsWith(r, StringComparison.OrdinalIgnoreCase) || r.StartsWith(full, StringComparison.OrdinalIgnoreCase)))
                throw new ArgumentException("--validation-watch-dir tidak boleh berada di dalam/mencakup folder instalasi Roblox");
        }
        bool elevated;
        using (var identity = WindowsIdentity.GetCurrent())
            elevated = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);

        return new PlatformServices
        {
            ProcessSource = source,
            ProcessInspector = inspector,
            SignatureVerifier = new WinSignatureVerifier(),
            ConnectionSource = new WinConnectionSource(),
            HandleSource = new WinHandleSource(),
            WindowSource = new WinWindowSource(),
            DriverSource = new WinDriverSource(),
            ExecutionHistorySource = new WinExecutionHistorySource(),
            PipeSource = new WinPipeSource(),
            NetworkConfigSource = new WinNetworkConfigSource(),
            UserFolderRoots = UserFolderRoots(),
            RobloxLogDirectories = [Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Roblox", "logs")],
            HostsFile = Path.Combine(Environment.SystemDirectory, "drivers", "etc", "hosts"),
            SelfImage = Environment.ProcessPath,
            InstallDirectories = dirs,
            VersionRoots = roots,
            InstallDiscoveryNote = note,
            HistoricalSources = [HistoricalLogSource.Sysmon(), HistoricalLogSource.Security4688()],
            LiveSources = mode >= CheckerMode.Enhanced ? [new SysmonLiveSource()] : [],
            PersistenceInspector = mode >= CheckerMode.Enhanced ? new PersistenceInspector() : null,
            ValidationWatchDirs = validationDirs.Select(Path.GetFullPath).ToList(),
            IsElevated = elevated,
        };
    }

    /// <summary>Desktop via Known Folder (mendukung redirect OneDrive). Gagal → tampilkan error dan minta lokasi lain.</summary>
    private static ReportWriter? CreateWriter(string? output, CheckerConfig config, string? tag)
    {
        string? problem = null;
        var dir = output ?? DesktopResolver.Resolve(out problem);
        if (dir is null) Console.Error.WriteLine("ERROR: Desktop tidak dapat ditentukan: " + problem);

        for (var attempt = 0; attempt < 4; attempt++)
        {
            if (dir is not null)
            {
                try
                {
                    return ReportWriter.CreateNew(dir, DateTimeOffset.Now, config.ReportMaxMiB * 1024L * 1024L, 64 * 1024,
                        TimeSpan.FromMilliseconds(config.FlushIntervalMs), tag);
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
                {
                    Console.Error.WriteLine($"ERROR: tidak bisa membuat laporan di '{dir}': {e.Message}");
                }
            }
            if (Console.IsInputRedirected || attempt == 3) break;
            Console.Write("Masukkan folder lain untuk laporan (kosong = batal): ");
            var input = Console.ReadLine()?.Trim().Trim('"');
            if (string.IsNullOrEmpty(input)) break;
            dir = input;
        }
        Console.Error.WriteLine("Laporan tidak dibuat. Sesi dibatalkan karena logging tidak aktif.");
        return null;
    }

    private static Args Parse(string[] argv)
    {
        var a = new Args();
        for (var i = 0; i < argv.Length; i++)
        {
            string Next() => i + 1 < argv.Length ? argv[++i] : throw new ArgumentException($"{argv[i]} butuh nilai");
            switch (argv[i].ToLowerInvariant())
            {
                case "--mode":
                    a.Mode = Next().ToLowerInvariant() switch
                    {
                        "basic" => CheckerMode.Basic,
                        "enhanced" => CheckerMode.Enhanced,
                        "advanced" => CheckerMode.Advanced,
                        var m => throw new ArgumentException($"mode '{m}' tidak dikenal"),
                    };
                    break;
                case "--duration": a.Duration = ParseDuration(Next()); break;
                case "--output": a.Output = Next(); break;
                case "--config": a.ConfigPath = Next(); break;
                case "--indicators": a.IndicatorsPath = Next(); break;
                case "--baseline": a.BaselinePath = Next(); break;
                case "--yes" or "-y": a.Yes = true; break;
                case "--participant": a.Participant = Next(); break;
                case "--simulate": a.Simulate = true; break;
                case "--validation-watch-dir": a.ValidationDirs.Add(Next()); break;
                case "--version": a.ShowVersion = true; break;
                case "--help" or "-h" or "/?": a.Help = true; break;
                default: throw new ArgumentException($"opsi '{argv[i]}' tidak dikenal");
            }
        }
        return a;
    }

    internal static TimeSpan ParseDuration(string s)
    {
        s = s.Trim().ToLowerInvariant();
        var unit = s[^1];
        var number = char.IsDigit(unit) ? s : s[..^1];
        if (!double.TryParse(number, NumberStyles.Float, CultureInfo.InvariantCulture, out var v) || v <= 0)
            throw new ArgumentException($"durasi '{s}' tidak valid");
        var d = unit switch
        {
            's' => TimeSpan.FromSeconds(v),
            'h' => TimeSpan.FromHours(v),
            _ => TimeSpan.FromMinutes(v),
        };
        return d < TimeSpan.FromSeconds(10) ? TimeSpan.FromSeconds(10) : d;
    }

    private static void PrintHelp()
    {
        Console.WriteLine("""
            Penggunaan: RobloxChecker.exe [opsi]
              --mode basic|enhanced|advanced   default basic
              --duration 30m|2h|90s            default: sampai Ctrl+C (angka tanpa satuan = menit)
              --output <folder>                default: Desktop (Known Folder, mendukung OneDrive)
              --config <file>                  default: checker.config.json di samping exe
              --indicators <file>              default: indicators.json di samping exe
              --baseline <file>                baseline tepercaya opsional (lihat docs)
              --yes                            jangan tunggu konfirmasi sebelum mulai
              --participant <nama>             nama/username peserta untuk laporan (tanpa ini akan ditanya)
              --simulate                       jalankan skenario sintetis berlabel SIMULASI
              --validation-watch-dir <folder>  VALIDASI: pantau folder uji milik tester (bukan instalasi Roblox)
              --version                        tampilkan versi dan status build
            Exit code: 0 tidak ditemukan indikator pada cakupan, 10 indikasi perlu ditinjau, 11 pemeriksaan tidak lengkap,
                       2 OS tidak didukung, 3 laporan tidak bisa dibuat, 64 argumen salah.
            """);
    }
}

internal static class DesktopResolver
{
    /// <summary>Environment.GetFolderPath(DesktopDirectory) memakai SHGetKnownFolderPath(FOLDERID_Desktop) di Windows, termasuk redirect OneDrive.</summary>
    public static string? Resolve(out string? problem)
    {
        problem = null;
        try
        {
            var path = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory, Environment.SpecialFolderOption.DoNotVerify);
            if (string.IsNullOrEmpty(path)) { problem = "Known Folder Desktop kosong"; return null; }
            if (!Directory.Exists(path)) { problem = $"folder Desktop '{path}' tidak ada"; return null; }
            return path;
        }
        catch (Exception e) when (e is PlatformNotSupportedException or ExternalException or IOException)
        {
            problem = e.Message;
            return null;
        }
    }
}
