using System.Security.Cryptography;
using RobloxChecker.Core.Analysis;
using RobloxChecker.Core.Config;
using RobloxChecker.Core.Files;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Pipeline;
using RobloxChecker.Core.Session;
using Xunit;

namespace RobloxChecker.Tests;

/// <summary>Deteksi umum lintas loader: overlay, provenance/packer, burst handle, lingkungan, driver, riwayat eksekusi. Fixture SIMULASI.</summary>
public class HardeningTests
{
    private const int RobloxPid = 9;
    private const int ExecPid = 77;
    private static readonly RobloxMatcher Matcher = new(new CheckerConfig().RobloxProcessNames);
    private static readonly RuleEngine Rules = new(IndicatorSet.Empty);

    private sealed class PathSignatures(string fallback, Dictionary<string, SignatureInfo>? byName = null) : ISignatureVerifier
    {
        public bool IsAvailable => true;
        public SignatureInfo Verify(string path) =>
            byName is not null && byName.TryGetValue(Path.GetFileName(path), out var s) ? s : new SignatureInfo(fallback, null);
    }

    private sealed class FakeWindows(params WindowInfo[] windows) : IWindowSource
    {
        public ProbeResult<IReadOnlyList<WindowInfo>> Snapshot() => ProbeResult<IReadOnlyList<WindowInfo>>.Ok(windows);
    }

    private sealed class CountingHandles(params ProcessHandleInfo[] handles) : IHandleSource
    {
        public int Calls { get; private set; }
        public ProbeResult<HandleScanResult> FindProcessHandles(IReadOnlyCollection<int> targetPids, uint accessMask)
        {
            Calls++;
            return ProbeResult<HandleScanResult>.Ok(new HandleScanResult(handles, "SIMULASI", []));
        }
    }

    private sealed class FakeDrivers : IDriverSource
    {
        public List<DriverInfo> Active { get; } = [];
        public ProbeResult<IReadOnlyList<DriverInfo>> ActiveDrivers() => ProbeResult<IReadOnlyList<DriverInfo>>.Ok(Active.ToList());
        public ProbeResult<uint> CodeIntegrityOptions() => ProbeResult<uint>.Ok(0x1);
    }

    private sealed class FakeHistory(params ExecutionHistoryResult[] results) : IExecutionHistorySource
    {
        public IReadOnlyList<ExecutionHistoryResult> Read() => results;
    }

    private sealed class FakePipes : IPipeSource
    {
        public List<string> Names { get; } = [];
        public ProbeResult<IReadOnlyList<string>> Snapshot() => ProbeResult<IReadOnlyList<string>>.Ok(Names.ToList());
    }

    private static Dictionary<int, (ProcessIdentity, string?)> Roblox() =>
        new() { [RobloxPid] = (new ProcessIdentity(RobloxPid, DateTimeOffset.Now.AddMinutes(-5)), @"C:\SIM\RobloxPlayerBeta.exe") };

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

    /// <summary>PE x64 minimal: satu section berisi entry point.</summary>
    private static byte[] MinimalPe(string sectionName, uint characteristics, bool randomData)
    {
        var pe = new byte[0x400 + 0x2000];
        pe[0] = (byte)'M'; pe[1] = (byte)'Z';
        BitConverter.GetBytes(0x80).CopyTo(pe, 0x3C);
        "PE\0\0"u8.ToArray().CopyTo(pe, 0x80);
        BitConverter.GetBytes((ushort)0x8664).CopyTo(pe, 0x84);
        BitConverter.GetBytes((ushort)1).CopyTo(pe, 0x86);
        BitConverter.GetBytes((ushort)0xF0).CopyTo(pe, 0x94);
        BitConverter.GetBytes(0x1000u).CopyTo(pe, 0x98 + 16);
        var sec = 0x98 + 0xF0;
        System.Text.Encoding.ASCII.GetBytes(sectionName).CopyTo(pe, sec);
        BitConverter.GetBytes(0x2000u).CopyTo(pe, sec + 8);
        BitConverter.GetBytes(0x1000u).CopyTo(pe, sec + 12);
        BitConverter.GetBytes(0x2000u).CopyTo(pe, sec + 16);
        BitConverter.GetBytes(0x400u).CopyTo(pe, sec + 20);
        BitConverter.GetBytes(characteristics).CopyTo(pe, sec + 36);
        var body = pe.AsSpan(0x400);
        if (randomData) new Random(42).NextBytes(body);
        else for (var i = 0; i < body.Length; i++) body[i] = (byte)(i % 16);
        return pe;
    }

    [Fact]
    public void Pe_inspector_flags_packer_section_rwx_and_high_entropy_but_not_plain_code()
    {
        var packed = PeInspector.Parse(new MemoryStream(MinimalPe(".vmp0", 0xE0000020, randomData: true)));
        Assert.True(packed.IsPe);
        Assert.Contains(packed.PackerMarkers, m => m.Contains("VMProtect"));
        Assert.Contains(packed.PackerMarkers, m => m.StartsWith("rwx_section:"));
        Assert.Contains(packed.PackerMarkers, m => m.StartsWith("entry_entropy:"));

        var plain = PeInspector.Parse(new MemoryStream(MinimalPe(".text", 0x60000020, randomData: false)));
        Assert.True(plain.IsPe);
        Assert.Empty(plain.PackerMarkers);
        Assert.True(plain.EntryEntropy < PeInspector.HighEntropy);

        Assert.False(PeInspector.Parse(new MemoryStream("bukan PE"u8.ToArray())).IsPe);
    }

    [Fact]
    public void Zone_identifier_keeps_host_path_only()
    {
        var (zone, host, referrer) = ProvenanceInspector.ParseZoneIdentifier(
            "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.test/page?ref=abc\r\nHostUrl=https://cdn.example.test/f/loader.exe?token=SECRET#x\r\n");
        Assert.Equal(3, zone);
        Assert.Equal("https://cdn.example.test/f/loader.exe", host);
        Assert.Equal("https://example.test/page", referrer);
        Assert.Null(ProvenanceInspector.ParseZoneIdentifier("ZoneId=3\nHostUrl=about:internet").HostUrl);
    }

    [Fact]
    public void Provenance_marks_unsigned_or_packed_file_suspicious_and_reads_motw()
    {
        using var d = new TempDir();
        var exe = d.File("tool.exe");
        File.WriteAllBytes(exe, MinimalPe(".text", 0x60000020, randomData: false));
        File.WriteAllText(exe + ":Zone.Identifier", "[ZoneTransfer]\nZoneId=3\nHostUrl=https://dl.example.test/tool.exe\n");

        var unsigned = new ProvenanceInspector(new PathSignatures("NotSigned")).Inspect(exe);
        Assert.True(unsigned.Exists);
        Assert.True(unsigned.Suspicious);
        Assert.Equal(3, unsigned.ZoneId);
        Assert.Equal("https://dl.example.test/tool.exe", unsigned.HostUrl);

        Assert.False(new ProvenanceInspector(new PathSignatures("Valid")).Inspect(exe).Suspicious);
        Assert.False(new ProvenanceInspector(new PathSignatures("NotSigned")).Inspect(d.File("hilang.exe")).Exists);
    }

    [Fact]
    public void Overlay_geometry_needs_topmost_layered_and_half_coverage()
    {
        var roblox = new WindowInfo(RobloxPid, "WINDOWSCLIENT", 0, 0, 0, 0, 1920, 1080, true);
        Assert.True(ExecutorSignalScanner.IsOverlayOver(new WindowInfo(ExecPid, "x", 0, 0x80028, 0, 0, 1920, 1080, true), roblox, out var full));
        Assert.Equal(1.0, full, 3);
        Assert.False(ExecutorSignalScanner.IsOverlayOver(new WindowInfo(ExecPid, "x", 0, 0x80000, 0, 0, 1920, 1080, true), roblox, out _));   // tidak topmost
        Assert.False(ExecutorSignalScanner.IsOverlayOver(new WindowInfo(ExecPid, "x", 0, 0x8, 0, 0, 1920, 1080, true), roblox, out _));       // tidak layered/transparan
        Assert.False(ExecutorSignalScanner.IsOverlayOver(new WindowInfo(ExecPid, "x", 0, 0x80028, 0, 0, 400, 300, true), roblox, out _));    // notifikasi kecil
        Assert.False(ExecutorSignalScanner.IsOverlayOver(new WindowInfo(ExecPid, "x", 0, 0x80028, 0, 0, 1920, 1080, false), roblox, out _)); // tersembunyi
    }

    [Fact]
    public void Unsigned_overlay_plus_read_handle_is_review_and_plus_write_handle_is_high()
    {
        foreach (var (access, expected) in new[] { (0x0010u, "review"), (0x0038u, "high") })
        {
            var bus = new EventBus(256);
            var inspector = new FakeInspector();
            inspector.Details[ExecPid] = new ProcessDetails(@"D:\Tools\esp.exe", DateTimeOffset.Now.AddHours(-1));
            var windows = new FakeWindows(
                new WindowInfo(RobloxPid, "WINDOWSCLIENT", 0, 0, 0, 0, 1920, 1080, true),
                new WindowInfo(ExecPid, "SimOverlay", 0, 0x80028, 0, 0, 1920, 1080, true));
            var scanner = new ExecutorSignalScanner(inspector, null, new PathSignatures("NotSigned"), Matcher, bus, null, selfPid: 1,
                new CountingHandles(new ProcessHandleInfo(ExecPid, RobloxPid, access)), windows);
            scanner.Scan(DateTimeOffset.Now, [new(RobloxPid, 1, "RobloxPlayerBeta.exe"), new(ExecPid, 1, "esp.exe")], Roblox());

            var events = bus.DrainAll();
            var overlay = Assert.Single(events, e => e.EventType == EventTypes.OverlayOverRoblox);
            Assert.Equal(Severity.Review, Rules.Classify(overlay).Severity);
            Assert.Equal("TOPMOST|LAYERED|TRANSPARENT", overlay.Get("flags"));
            Assert.Single(events, e => e.EventType == EventTypes.ExecutableProvenance);   // satu per pelaku walau 3 sinyal
            var finding = Correlate(events).Last();
            Assert.Equal(expected, finding.Get("level"));
            // REVIEW sudah keluar dari E+C sebelum overlay; temuan hanya ditulis ulang kalau tingkatnya naik (D+U → HIGH).
            Assert.Contains(expected == "high" ? "U:" : "E:", finding.Get("signals"));
        }
    }

    [Fact]
    public void Signed_overlay_is_info_and_not_counted()
    {
        var bus = new EventBus(256);
        var inspector = new FakeInspector();
        inspector.Details[ExecPid] = new ProcessDetails(@"C:\Program Files\Chat\chat.exe", DateTimeOffset.Now.AddHours(-1));
        var windows = new FakeWindows(
            new WindowInfo(RobloxPid, "WINDOWSCLIENT", 0, 0, 0, 0, 1920, 1080, true),
            new WindowInfo(ExecPid, "ChatOverlay", 0, 0x80028, 0, 0, 1920, 1080, true));
        var scanner = new ExecutorSignalScanner(inspector, null, new PathSignatures("Valid"), Matcher, bus, null, selfPid: 1, windows: windows);
        scanner.Scan(DateTimeOffset.Now, [new(RobloxPid, 1, "RobloxPlayerBeta.exe"), new(ExecPid, 1, "chat.exe")], Roblox());
        var events = bus.DrainAll();
        Assert.Equal(Severity.Info, Rules.Classify(Assert.Single(events, e => e.EventType == EventTypes.OverlayOverRoblox)).Severity);
        Assert.Empty(Correlate(events));
    }

    [Fact]
    public void Handle_burst_scans_fast_after_roblox_starts_and_rearms_on_new_process()
    {
        var bus = new EventBus(256);
        var handles = new CountingHandles();
        var scanner = new ExecutorSignalScanner(new FakeInspector(), null, new NullSignatureVerifier(), Matcher, bus, null, selfPid: 1, handles)
        {
            HandleBurstDuration = TimeSpan.FromSeconds(120),
            NewProcessBurstDuration = TimeSpan.FromSeconds(60),
        };
        var t0 = DateTimeOffset.Now;
        List<RawProcess> procs = [new(RobloxPid, 1, "RobloxPlayerBeta.exe")];

        scanner.Scan(t0, procs, Roblox());
        Assert.Equal(1, handles.Calls);
        Assert.True(scanner.BurstActive(t0.AddSeconds(100)));
        scanner.FastScan(t0.AddSeconds(2), procs, Roblox());
        scanner.FastScan(t0.AddSeconds(4), procs, Roblox());
        Assert.Equal(3, handles.Calls);

        scanner.FastScan(t0.AddSeconds(200), procs, Roblox());   // burst habis
        Assert.Equal(3, handles.Calls);

        scanner.FastScan(t0.AddSeconds(202), [.. procs, new(ExecPid, 1, "injector.exe")], Roblox());   // proses baru → burst lagi
        Assert.Equal(4, handles.Calls);
        Assert.Equal(3, scanner.FastHandleScans);

        scanner.FastScan(t0.AddSeconds(204), procs, new Dictionary<int, (ProcessIdentity, string?)>());   // Roblox tidak jalan
        Assert.Equal(4, handles.Calls);
    }

    [Fact]
    public void Roblox_dir_inventory_flags_only_non_roblox_microsoft_binaries_once()
    {
        using var d = new TempDir();
        foreach (var f in new[] { "RobloxPlayerBeta.exe", "WebView2Loader.dll", "version.dll", "readme.txt" }) File.WriteAllText(d.File(f), "SIMULASI");
        var sigs = new PathSignatures("NotSigned", new()
        {
            ["RobloxPlayerBeta.exe"] = new("Valid", "Roblox Corporation"),
            ["WebView2Loader.dll"] = new("Valid", "Microsoft Corporation"),
        });
        var bus = new EventBus(256);
        var env = new EnvironmentScanner(bus, sigs, IndicatorSet.Empty, new CheckerConfig(), null, Matcher, null, null, null, null, () => true);
        env.InventoryRobloxDir(DateTimeOffset.Now, d.Path);
        env.InventoryRobloxDir(DateTimeOffset.Now, d.Path);
        var o = Assert.Single(bus.DrainAll());
        Assert.Equal(EventTypes.RobloxDirForeignBinary, o.EventType);
        Assert.EndsWith("version.dll", o.Get("path"));
        Assert.Equal(Severity.Review, Rules.Classify(o).Severity);
    }

    [Fact]
    public void User_folder_scan_finds_executor_folder_within_depth_without_running_process()
    {
        using var d = new TempDir();
        Directory.CreateDirectory(Path.Combine(d.Path, "Tools", "SomeExec", "autoexec"));
        Directory.CreateDirectory(Path.Combine(d.Path, "Tools", "SomeExec", "workspace"));
        Directory.CreateDirectory(Path.Combine(d.Path, "a", "b", "c", "Deep", "autoexec"));
        Directory.CreateDirectory(Path.Combine(d.Path, "a", "b", "c", "Deep", "workspace"));
        var bus = new EventBus(256);
        var env = new EnvironmentScanner(bus, new NullSignatureVerifier(), IndicatorSet.Empty, new CheckerConfig(), null, Matcher, null, null, null, null, () => false);
        env.ScanUserFolders(DateTimeOffset.Now, [(d.Path, 2)]);
        var found = Assert.Single(bus.DrainAll());
        Assert.Equal(EventTypes.ExecutorFolderFound, found.EventType);
        Assert.EndsWith("SomeExec", found.Get("executor_root"));
        Assert.NotNull(found.Get("last_activity"));
        Assert.Equal(Severity.Review, Rules.Classify(found).Severity);
    }

    [Fact]
    public void Drivers_flag_unsigned_missing_and_indicator_match_and_track_session_changes()
    {
        using var d = new TempDir();
        var okDriver = d.File("vendor.sys");
        var badDriver = d.File("unsigned.sys");
        var vulnDriver = d.File("vuln.sys");
        foreach (var f in new[] { okDriver, badDriver }) File.WriteAllText(f, "SIMULASI " + f);
        File.WriteAllText(vulnDriver, "SIMULASI driver rentan");
        var vulnHash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(vulnDriver)));
        var indicators = new IndicatorSet();
        indicators.Add(new IndicatorEntry { Id = "SIM-1", Type = "sha256", Value = vulnHash, Source = "SIMULASI", Date = "2026-01-01", Reason = "driver rentan" });
        var sigs = new PathSignatures("Valid", new() { ["unsigned.sys"] = new("NotSigned", null) });
        var drivers = new FakeDrivers();
        drivers.Active.AddRange([new("vendor", okDriver), new("unsigned", badDriver), new("ghost", Path.Combine(d.Path, "ghost.sys"))]);
        var bus = new EventBus(256);
        var env = new EnvironmentScanner(bus, sigs, indicators, new CheckerConfig(), null, Matcher, drivers, null, null, null, () => true, windowsDir: "/SIM-WINDOWS");

        env.ScanDrivers(DateTimeOffset.Now);
        var initial = bus.DrainAll();
        Assert.Equal(2, initial.Count);
        Assert.All(initial, o => Assert.Equal(EventTypes.SuspiciousDriver, o.EventType));
        Assert.Contains(initial, o => o.Get("driver") == "unsigned" && o.Get("reasons")!.Contains("NotSigned"));
        Assert.Contains(initial, o => o.Get("driver") == "ghost" && o.Get("reasons")!.Contains("tidak ditemukan"));

        drivers.Active.RemoveAll(x => x.Name == "ghost");
        drivers.Active.Add(new("vuln", vulnDriver));
        env.ScanDrivers(DateTimeOffset.Now);
        var changes = bus.DrainAll();
        var loaded = Assert.Single(changes, o => o.Get("change") == "loaded");
        Assert.Equal(Severity.High, new RuleEngine(indicators).Classify(loaded).Severity);   // hash cocok indikator
        Assert.Single(changes, o => o.Get("change") == "unloaded" && o.Get("driver") == "ghost");
        Assert.Equal(2, env.DriverChanges);
    }

    [Fact]
    public void Code_integrity_concerns_are_review()
    {
        Assert.Equal(Severity.Review, Rules.Classify(EnvironmentScanner.CodeIntegrityObservation(DateTimeOffset.Now, 0x3)).Severity);   // test-signing
        Assert.Equal(Severity.Review, Rules.Classify(EnvironmentScanner.CodeIntegrityObservation(DateTimeOffset.Now, 0x0)).Severity);   // CI mati
        var ok = EnvironmentScanner.CodeIntegrityObservation(DateTimeOffset.Now, 0x401);
        Assert.Equal(Severity.Info, Rules.Classify(ok).Severity);
        Assert.Equal("on", ok.Get("hvci"));
    }

    [Fact]
    public void Execution_history_reports_only_user_location_suspicious_or_executor_entries()
    {
        using var d = new TempDir();
        var execDir = Path.Combine(d.Path, "Downloads", "Exec");
        Directory.CreateDirectory(Path.Combine(execDir, "autoexec"));
        Directory.CreateDirectory(Path.Combine(execDir, "workspace"));
        var execExe = Path.Combine(execDir, "ui.exe");
        File.WriteAllText(execExe, "SIMULASI");
        var signedExe = Path.Combine(d.Path, "Downloads", "setup.exe");
        File.WriteAllText(signedExe, "SIMULASI");
        var now = DateTimeOffset.Now;
        var history = new FakeHistory(
            new ExecutionHistoryResult("BAM", ProbeResult<IReadOnlyList<ExecutionRecord>>.Fail(ProbeStatus.AccessDenied, "SIMULASI butuh admin")),
            new ExecutionHistoryResult("UserAssist", ProbeResult<IReadOnlyList<ExecutionRecord>>.Ok(new List<ExecutionRecord>
            {
                new(execExe, null, "CompatibilityAssistant"),                                   // folder executor, tanpa waktu → REVIEW
                new(@"C:\Users\SIM\Downloads\deleted_loader.exe", now.AddHours(-2), "UserAssist", 3), // terhapus, baru → INFO
                new(@"C:\Users\SIM\Downloads\old.exe", now.AddDays(-10), "UserAssist"),          // di luar lookback
                new(@"C:\Program Files\App\app.exe", now.AddHours(-1), "UserAssist"),           // bukan folder pengguna
                new(signedExe, now.AddHours(-1), "UserAssist"),                                 // bertanda tangan valid
                new(@"C:\Users\SIM\Downloads\RobloxChecker.exe", now.AddHours(-1), "UserAssist"), // checker sendiri
            })));
        var sigs = new PathSignatures("NotSigned", new() { ["setup.exe"] = new("Valid", "Vendor") });
        var bus = new EventBus(256);
        var env = new EnvironmentScanner(bus, sigs, IndicatorSet.Empty, new CheckerConfig(), null, Matcher, null, history, null,
            @"C:\Users\SIM\Downloads\RobloxChecker.exe", () => false);

        env.ScanExecutionHistory(now);
        var events = bus.DrainAll();
        Assert.Single(events, e => e.EventType == EventTypes.CheckUnavailable && e.Get("check") == "execution_history:BAM");
        var hist = events.Where(e => e.EventType == EventTypes.HistoricalExecution).ToList();
        Assert.Equal(2, hist.Count);
        var exec = Assert.Single(hist, e => e.Get("path") == execExe);
        Assert.Equal(Severity.Review, Rules.Classify(exec).Severity);
        var deleted = Assert.Single(hist, e => e.Get("path")!.EndsWith("deleted_loader.exe"));
        Assert.Equal("no", deleted.Get("exists"));
        Assert.Equal(Severity.Info, Rules.Classify(deleted).Severity);
        Assert.All(hist, e => Assert.Equal(EventOrigin.Historical, e.Origin));
    }

    [Fact]
    public void Pipes_after_baseline_match_indicator_or_go_to_summary()
    {
        var indicators = new IndicatorSet();
        indicators.Add(new IndicatorEntry { Id = "SIM-P", Type = "pipe_name", Value = "sim_exec_pipe", Source = "SIMULASI", Date = "2026-01-01", Reason = "uji" });
        var pipes = new FakePipes();
        pipes.Names.Add("existing");
        var bus = new EventBus(256);
        var env = new EnvironmentScanner(bus, new NullSignatureVerifier(), indicators, new CheckerConfig(), null, Matcher, null, null, pipes, null, () => true);
        env.ScanPipes(DateTimeOffset.Now);
        pipes.Names.AddRange(["sim_exec_pipe", "random_pipe"]);
        env.ScanPipes(DateTimeOffset.Now);
        var o = Assert.Single(bus.DrainAll());
        Assert.Equal(Severity.Review, new RuleEngine(indicators).Classify(o).Severity);
        Assert.Equal(["random_pipe"], env.NewPipesWhileRoblox);
    }
}
