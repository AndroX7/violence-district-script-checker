using System.Buffers.Binary;
using System.Text;
using RobloxChecker.Core.Analysis;
using RobloxChecker.Core.Config;
using RobloxChecker.Core.Files;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Pipeline;
using RobloxChecker.Core.Session;
using Xunit;

namespace RobloxChecker.Tests;

/// <summary>Overlay yang disembunyikan dari capture, Secure Boot, Prefetch, dan log client Roblox. Fixture SIMULASI.</summary>
public class CoverageExtensionTests
{
    private const int RobloxPid = 9;
    private const int ExecPid = 77;
    private static readonly RobloxMatcher Matcher = new(new CheckerConfig().RobloxProcessNames);
    private static readonly RuleEngine Rules = new(IndicatorSet.Empty);
    private static readonly WindowInfo RobloxWindow = new(RobloxPid, "WINDOWSCLIENT", 0, 0, 0, 0, 1920, 1080, true);

    private sealed class Signatures(string status) : ISignatureVerifier
    {
        public bool IsAvailable => true;
        public SignatureInfo Verify(string path) => new(status, status == "Valid" ? "Contoso Ltd" : null);
    }

    private sealed class FakeWindows(params WindowInfo[] windows) : IWindowSource
    {
        public ProbeResult<IReadOnlyList<WindowInfo>> Snapshot() => ProbeResult<IReadOnlyList<WindowInfo>>.Ok(windows);
    }

    private static List<Observation> ScanWindows(string signature, WindowInfo window)
    {
        var bus = new EventBus(256);
        var inspector = new FakeInspector();
        inspector.Details[ExecPid] = new ProcessDetails(@"D:\Tools\menu.exe", DateTimeOffset.Now.AddHours(-1));
        var scanner = new ExecutorSignalScanner(inspector, null, new Signatures(signature), Matcher, bus, null, selfPid: 1,
            windows: new FakeWindows(RobloxWindow, window));
        var roblox = new Dictionary<int, (ProcessIdentity, string?)>
        {
            [RobloxPid] = (new ProcessIdentity(RobloxPid, DateTimeOffset.Now.AddMinutes(-5)), @"C:\SIM\RobloxPlayerBeta.exe"),
        };
        scanner.Scan(DateTimeOffset.Now, [new(RobloxPid, 1, "RobloxPlayerBeta.exe"), new(ExecPid, 1, "menu.exe")], roblox);
        return bus.DrainAll();
    }

    private static List<Observation> Correlate(IEnumerable<Observation> events)
    {
        var corr = new ExecutorCorrelator();
        var n = 0;
        var findings = new List<Observation>();
        foreach (var e in events)
        {
            e.EventId ??= "E" + ++n;
            findings.AddRange(corr.Add(e));
        }
        return findings;
    }

    // ---------------- Overlay disembunyikan dari capture ----------------

    [Fact]
    public void Capture_hidden_window_counts_even_when_small_and_not_click_through()
    {
        var menu = new WindowInfo(ExecPid, "Menu", 0, 0, 100, 100, 500, 400, true, 0x11);
        Assert.True(ExecutorSignalScanner.IsCaptureHiddenOver(menu, RobloxWindow, out _));
        Assert.False(ExecutorSignalScanner.IsOverlayOver(menu, RobloxWindow, out _));
        Assert.False(ExecutorSignalScanner.IsCaptureHiddenOver(menu with { DisplayAffinity = 0 }, RobloxWindow, out _));
        Assert.False(ExecutorSignalScanner.IsCaptureHiddenOver(menu with { Visible = false }, RobloxWindow, out _));
        Assert.False(ExecutorSignalScanner.IsCaptureHiddenOver(menu with { Left = 1900, Right = 2300 }, RobloxWindow, out _));   // hampir tidak menumpuk
    }

    [Fact]
    public void Unsigned_capture_hidden_overlay_is_review_and_correlates_on_its_own()
    {
        var events = ScanWindows("NotSigned", new WindowInfo(ExecPid, "Esp", 0, 0x80028, 0, 0, 1920, 1080, true, 0x11));
        var overlay = Assert.Single(events, e => e.EventType == EventTypes.OverlayOverRoblox);
        Assert.Equal("yes", overlay.Get("capture_hidden"));
        Assert.Equal("WDA_EXCLUDEFROMCAPTURE", overlay.Get("display_affinity"));
        var verdict = Rules.Classify(overlay);
        Assert.Equal(Severity.Review, verdict.Severity);
        Assert.Contains("DISEMBUNYIKAN", verdict.Interpretation);

        var finding = Assert.Single(Correlate([overlay]));
        Assert.Equal("review", finding.Get("level"));
        Assert.Contains("disembunyikan dari capture", finding.Get("signals"));
    }

    [Fact]
    public void Plain_unsigned_overlay_alone_still_does_not_correlate()
    {
        var events = ScanWindows("NotSigned", new WindowInfo(ExecPid, "Crosshair", 0, 0x80028, 0, 0, 1920, 1080, true));
        var overlay = Assert.Single(events, e => e.EventType == EventTypes.OverlayOverRoblox);
        Assert.Null(overlay.Get("capture_hidden"));
        Assert.Empty(Correlate([overlay]));
    }

    [Fact]
    public void Signed_capture_hidden_window_is_review_but_not_an_executor_signal()
    {
        var events = ScanWindows("Valid", new WindowInfo(ExecPid, "Vault", 0, 0, 200, 200, 900, 700, true, 0x11));
        var overlay = Assert.Single(events, e => e.EventType == EventTypes.OverlayOverRoblox);
        Assert.Equal(Severity.Review, Rules.Classify(overlay).Severity);
        Assert.Empty(Correlate([overlay]));
    }

    // ---------------- Secure Boot ----------------

    [Fact]
    public void Secure_boot_status_is_context_only()
    {
        var now = DateTimeOffset.Now;
        Assert.Equal("on", EnvironmentScanner.SecureBootObservation(now, 1).Get("secure_boot"));
        Assert.Equal("off", EnvironmentScanner.SecureBootObservation(now, 0).Get("secure_boot"));
        Assert.Equal("unsupported", EnvironmentScanner.SecureBootObservation(now, null).Get("secure_boot"));
        foreach (uint? s in new uint?[] { 1, 0, null })
            Assert.Equal(Severity.Info, Rules.Classify(EnvironmentScanner.SecureBootObservation(now, s)).Severity);
    }

    // ---------------- Prefetch ----------------

    /// <summary>File .pf versi 30 (Windows 10/11) setelah didekompresi, hanya field yang dibaca parser.</summary>
    private static byte[] Prefetch30(string exe, string[] names, DateTimeOffset lastRun, uint runs, bool variant2 = false)
    {
        var strings = Encoding.Unicode.GetBytes(string.Concat(names.Select(n => n + "\0")));
        const int strOff = 0x200;
        var d = new byte[strOff + strings.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(d, 30);
        "SCCA"u8.CopyTo(d.AsSpan(4));
        Encoding.Unicode.GetBytes(exe).CopyTo(d, 0x10);
        BinaryPrimitives.WriteUInt32LittleEndian(d.AsSpan(0x54), variant2 ? 0x128u : 0x130u);
        BinaryPrimitives.WriteUInt32LittleEndian(d.AsSpan(0x64), strOff);
        BinaryPrimitives.WriteUInt32LittleEndian(d.AsSpan(0x68), (uint)strings.Length);
        BinaryPrimitives.WriteInt64LittleEndian(d.AsSpan(0x80), lastRun.AddHours(-3).ToFileTime());
        BinaryPrimitives.WriteInt64LittleEndian(d.AsSpan(0x88), lastRun.ToFileTime());
        BinaryPrimitives.WriteUInt32LittleEndian(d.AsSpan(variant2 ? 0xC8 : 0xD0), runs);
        strings.CopyTo(d, strOff);
        return d;
    }

    [Fact]
    public void Prefetch_v30_yields_exe_path_last_run_and_run_count()
    {
        var last = new DateTimeOffset(2026, 11, 29, 21, 15, 0, TimeSpan.Zero);
        foreach (var variant2 in new[] { false, true })
        {
            var data = Prefetch30("SOLARA.EXE",
            [
                @"\VOLUME{01DA1B2C3D4E5F60-A1B2C3D4}\WINDOWS\SYSTEM32\NTDLL.DLL",
                @"\VOLUME{01DA1B2C3D4E5F60-A1B2C3D4}\USERS\PLAYER\APPDATA\LOCAL\SOLARA\SOLARA.EXE",
            ], last, 7, variant2);
            var info = Assert.IsType<PrefetchInfo>(PrefetchParser.Parse(data, last));
            Assert.Equal(30, info.Version);
            Assert.Equal("SOLARA.EXE", info.ExeName);
            Assert.Equal(last, info.LastRun);
            Assert.Equal(7, info.RunCount);
            var nt = PrefetchParser.ExecutablePath(info);
            Assert.Equal(@"\VOLUME{01DA1B2C3D4E5F60-A1B2C3D4}\USERS\PLAYER\APPDATA\LOCAL\SOLARA\SOLARA.EXE", nt);
            Assert.Equal(@"C:\USERS\PLAYER\APPDATA\LOCAL\SOLARA\SOLARA.EXE",
                PrefetchParser.ToWin32Path(nt!, s => s == 0xA1B2C3D4 ? "C:" : null, []));
            Assert.Null(PrefetchParser.ToWin32Path(nt!, _ => null, []));   // volume sudah tidak terpasang
        }
    }

    [Fact]
    public void Prefetch_truncated_name_device_paths_and_garbage()
    {
        var info = new PrefetchInfo(30, "VERYLONGEXECUTORBOOTSTRAPPER.", [@"\DEVICE\HARDDISKVOLUME3\USERS\P\DOWNLOADS\VERYLONGEXECUTORBOOTSTRAPPER.EXE"], null, null);
        var nt = PrefetchParser.ExecutablePath(info);
        Assert.NotNull(nt);
        Assert.Equal(@"C:\USERS\P\DOWNLOADS\VERYLONGEXECUTORBOOTSTRAPPER.EXE",
            PrefetchParser.ToWin32Path(nt!, _ => null, [(@"\Device\HarddiskVolume3", "C:")]));

        Assert.Null(PrefetchParser.Parse(new byte[0x100]));
        var bad = Prefetch30("X.EXE", [@"\VOLUME{01-00000001}\X.EXE"], DateTimeOffset.Now, 1);
        BinaryPrimitives.WriteUInt32LittleEndian(bad.AsSpan(0x68), 0xFFFFFF);   // ukuran string melewati file
        var parsed = Assert.IsType<PrefetchInfo>(PrefetchParser.Parse(bad));
        Assert.Empty(parsed.FileNames);
    }

    [Fact]
    public void Prefetch_compressed_header()
    {
        var mam = new byte[16];
        "MAM"u8.CopyTo(mam);
        mam[3] = 0x04;
        BinaryPrimitives.WriteUInt32LittleEndian(mam.AsSpan(4), 5000);
        Assert.True(PrefetchParser.TryReadCompressedHeader(mam, out var format, out var size, out var offset));
        Assert.Equal((4, 5000, 8), (format, size, offset));
        mam[3] = 0x84;
        Assert.True(PrefetchParser.TryReadCompressedHeader(mam, out _, out _, out offset));
        Assert.Equal(12, offset);
        Assert.False(PrefetchParser.TryReadCompressedHeader(Prefetch30("A.EXE", [], DateTimeOffset.Now, 1), out _, out _, out _));
    }

    // ---------------- Log client Roblox ----------------

    private static string LogLine(DateTimeOffset t, string tag, string message) =>
        $"{t.UtcDateTime:yyyy-MM-ddTHH:mm:ss.fffZ},12.345678,1a2b,6 [{tag}] {message}\n";

    [Fact]
    public void Roblox_log_scanner_reports_executor_functions_with_url_and_tails_new_lines()
    {
        using var dir = new TempDir();
        var start = DateTimeOffset.Now;
        var log = dir.File("0.650.0.6500_20261130T100000Z_Player_ab12_last.log");
        File.WriteAllText(log,
            LogLine(start.AddHours(-2), "FLog::Output", "Hello from the game") +
            LogLine(start.AddHours(-2), "FLog::Output", "FFlagHttpGetAsyncEnabled=true getgenvX") +
            LogLine(start.AddHours(-1), "FLog::Error", "loadstring(game:HttpGet(\"https://raw.example.test/vd/hub.lua\"))() failed: HTTP 404") +
            LogLine(start.AddHours(-1), "FLog::Error", "loadstring(game:HttpGet(\"https://raw.example.test/vd/hub.lua\"))() failed: HTTP 404"));

        var bus = new EventBus(256);
        var scanner = new RobloxLogScanner(bus, new CheckerConfig(), [dir.Path], start);
        scanner.Scan(start);
        var first = Assert.Single(bus.DrainAll());
        Assert.Equal(EventTypes.RobloxLogExecutorTrace, first.EventType);
        Assert.Equal(EventOrigin.Historical, first.Origin);
        Assert.Equal("loadstring(game:HttpGet)", first.Get("apis"));
        Assert.Equal("https://raw.example.test/vd/hub.lua", first.Get("url"));
        Assert.Equal(Severity.Review, Rules.Classify(first).Severity);

        // Baris baru saat sesi berjalan (yang terakhir belum selesai ditulis) → hanya baris lengkap, origin live.
        File.AppendAllText(log, LogLine(start.AddMinutes(1), "FLog::Output", "getgenv().AutoParry = true; hookfunction ok") +
                                "2026-11-30T10:01:00.000Z,1,1,6 [FLog::Output] identifyexec");
        scanner.Scan(start.AddMinutes(1));
        var live = Assert.Single(bus.DrainAll());
        Assert.Equal(EventOrigin.Live, live.Origin);
        Assert.Equal("getgenv, hookfunction", live.Get("apis"));

        File.AppendAllText(log, "utor()\n");
        scanner.Scan(start.AddMinutes(2));
        Assert.Equal("identifyexecutor", Assert.Single(bus.DrainAll()).Get("apis"));
        Assert.Equal(3, scanner.Reported);
    }

    [Fact]
    public void Roblox_log_scanner_ignores_old_logs_and_missing_folders()
    {
        using var dir = new TempDir();
        var old = dir.File("old.log");
        File.WriteAllText(old, LogLine(DateTimeOffset.Now.AddDays(-5), "FLog::Output", "getgenv()"));
        File.SetLastWriteTime(old, DateTime.Now.AddDays(-5));
        var bus = new EventBus(64);
        new RobloxLogScanner(bus, new CheckerConfig(), [dir.Path, dir.File("tidak-ada")], DateTimeOffset.Now).Scan(DateTimeOffset.Now);
        Assert.Empty(bus.DrainAll());
    }

    [Fact]
    public void Roblox_log_line_parsing()
    {
        var t = RobloxLogScanner.LineTime("2026-11-30T10:00:00.123Z,12.3,1a2b,6 [FLog::Output] hi");
        Assert.Equal(new DateTimeOffset(2026, 11, 30, 10, 0, 0, 123, TimeSpan.Zero), t);
        Assert.Null(RobloxLogScanner.LineTime("no timestamp here"));
        Assert.Equal("hi there", RobloxLogScanner.Message("2026-11-30T10:00:00.123Z,12.3,1a2b,6 [FLog::Output] hi there"));
    }

    [Fact]
    public void Hosts_entries_for_roblox_domains_are_review_and_others_ignored()
    {
        var now = DateTimeOffset.Now;
        string[] lines =
        [
            "# 127.0.0.1 setup.rbxcdn.com   (komentar, diabaikan)",
            "127.0.0.1 localhost",
            "0.0.0.0 setup.rbxcdn.com clientsettings.roblox.com",
            "10.1.2.3\tROBLOX.COM.",
            "0.0.0.0 notroblox.com fakeroblox.com.evil",
        ];
        var o = EnvironmentScanner.HostsObservation(now, lines);
        Assert.NotNull(o);
        Assert.Equal(EventTypes.HostsRobloxEntry, o!.EventType);
        Assert.Equal("3", o.Get("count"));
        Assert.Contains("setup.rbxcdn.com → 0.0.0.0", o.Get("entries"));
        Assert.Contains("roblox.com → 10.1.2.3", o.Get("entries"));
        Assert.DoesNotContain("notroblox", o.Get("entries"));
        Assert.Equal(Severity.Review, Rules.Classify(o).Severity);

        Assert.Null(EnvironmentScanner.HostsObservation(now, ["127.0.0.1 localhost", "::1 localhost", ""]));
    }

    [Fact]
    public void Hosts_file_check_reads_file_and_skips_missing_file()
    {
        using var dir = new TempDir();
        var hosts = dir.File("hosts");
        File.WriteAllText(hosts, "0.0.0.0 setup.rbxcdn.com\r\n");
        var bus = new EventBus(64);
        var env = new EnvironmentScanner(bus, new NullSignatureVerifier(), IndicatorSet.Empty, new CheckerConfig(), null, Matcher,
            null, null, null, null, () => false);
        env.CheckHostsFile(DateTimeOffset.Now, dir.File("tidak-ada"));
        Assert.Empty(bus.DrainAll());
        env.CheckHostsFile(DateTimeOffset.Now, hosts);
        var o = Assert.Single(bus.DrainAll());
        Assert.Equal(hosts, o.Get("path"));
    }

    [Fact]
    public void Self_hash_and_participant_cleanup()
    {
        using var dir = new TempDir();
        var exe = dir.File("checker.exe");
        File.WriteAllText(exe, "abc");
        Assert.Equal("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", SelfIntegrity.Sha256(exe));
        Assert.Null(SelfIntegrity.Sha256(null));
        Assert.Equal("Budi", SelfIntegrity.CleanParticipant("  Budi\r\n"));
        Assert.Equal("", SelfIntegrity.CleanParticipant(null));
        Assert.Equal(64, SelfIntegrity.CleanParticipant(new string('x', 100)).Length);
    }
}
