using System.Security.Cryptography;
using System.Text;
using RobloxChecker.Core.Config;
using RobloxChecker.Core.Files;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Pipeline;
using RobloxChecker.Core.Report;
using RobloxChecker.Core.Session;
using Xunit;

namespace RobloxChecker.Tests;

public class FileAndSessionTests
{
    [Fact]
    public async Task HashWorker_streams_sha256_and_handles_missing_file()
    {
        using var dir = new TempDir();
        var path = dir.File("dummy.dll");
        var bytes = Encoding.UTF8.GetBytes(new string('s', 300_000));
        await File.WriteAllBytesAsync(path, bytes);
        using var worker = new HashWorker(8, TimeSpan.Zero, new FileIdentityCache(8, TimeSpan.FromMinutes(1)), new NullSignatureVerifier(), (_, _) => { });
        var id = await worker.ComputeAsync(path, CancellationToken.None);
        Assert.Equal(FileReadStatus.Ok, id.Status);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(bytes)), id.Sha256);

        var missing = await worker.ComputeAsync(dir.File("hilang.dll"), CancellationToken.None);
        Assert.Equal(FileReadStatus.Missing, missing.Status);
    }

    [Fact]
    public void HashWorker_coalesces_repeated_changes_and_bounds_queue()
    {
        using var worker = new HashWorker(2, TimeSpan.FromSeconds(5), new FileIdentityCache(8, TimeSpan.FromMinutes(1)), new NullSignatureVerifier(), (_, _) => { });
        Assert.True(worker.TryEnqueue(new HashJob("/a", "E1", HashPurpose.FileChange, "FILE_IDENTITY", "x")));
        Assert.True(worker.TryEnqueue(new HashJob("/a", "E1", HashPurpose.FileChange, "FILE_IDENTITY", "x")));
        Assert.Equal(1, worker.PendingCount);
        Assert.True(worker.TryEnqueue(new HashJob("/b", "E2", HashPurpose.FileChange, "FILE_IDENTITY", "x")));
        Assert.False(worker.TryEnqueue(new HashJob("/c", "E3", HashPurpose.FileChange, "FILE_IDENTITY", "x")));
        Assert.Equal(1, worker.Rejected);
    }

    [Fact]
    public void Cache_invalidates_when_file_metadata_changes()
    {
        var cache = new FileIdentityCache(2, TimeSpan.FromMinutes(5));
        var t = DateTime.UtcNow;
        cache.Put(new FileIdentity("/x", FileReadStatus.Ok, "AA", 10, t, null, null, null, null, null));
        Assert.NotNull(cache.TryGet("/x", 10, t));
        Assert.Null(cache.TryGet("/x", 11, t));
        cache.Put(new FileIdentity("/1", FileReadStatus.Ok, "1", 1, t, null, null, null, null, null));
        cache.Put(new FileIdentity("/2", FileReadStatus.Ok, "2", 1, t, null, null, null, null, null));
        cache.Put(new FileIdentity("/3", FileReadStatus.Ok, "3", 1, t, null, null, null, null, null));
        Assert.Equal(2, cache.Count);
    }

    [Fact]
    public async Task FileMonitor_reports_change_rename_delete_on_dummy_files()
    {
        using var dir = new TempDir();
        var version = Path.Combine(dir.Path, "version-SIM");
        Directory.CreateDirectory(version);
        await File.WriteAllTextAsync(Path.Combine(version, "a.dll"), "SIMULASI");
        var bus = new EventBus(1024);
        using var monitor = new FileMonitor(bus, new CheckerConfig());
        Assert.Empty(monitor.Start([version], []));
        var snapshot = bus.DrainAll();
        Assert.Contains(snapshot, o => o.EventType == EventTypes.FileSnapshot && o.HashPurpose == HashPurpose.Snapshot);

        await Task.Delay(300);
        await File.AppendAllTextAsync(Path.Combine(version, "a.dll"), "ubah");
        await Task.Delay(300);
        File.Move(Path.Combine(version, "a.dll"), Path.Combine(version, "b.dll"));
        await Task.Delay(300);
        File.Delete(Path.Combine(version, "b.dll"));
        await File.WriteAllTextAsync(Path.Combine(version, "abaikan.txt"), "bukan ekstensi yang dipantau");

        var events = await bus.WaitFor(l => l.Any(o => o.EventType == EventTypes.FileDeleted), TimeSpan.FromSeconds(10));
        Assert.Contains(events, o => o.EventType is EventTypes.FileChanged or EventTypes.FileCreated);
        Assert.Contains(events, o => o.EventType == EventTypes.FileRenamed || (o.EventType == EventTypes.FileCreated && o.Get("path")!.EndsWith("b.dll", StringComparison.Ordinal)));
        Assert.Contains(events, o => o.EventType == EventTypes.FileDeleted);
        Assert.DoesNotContain(events, o => o.Get("path")?.EndsWith(".txt", StringComparison.Ordinal) == true);
    }

    [Fact]
    public async Task FileMonitor_rescan_finds_changes_missed_by_watcher()
    {
        using var dir = new TempDir();
        var version = Path.Combine(dir.Path, "version-SIM");
        Directory.CreateDirectory(version);
        await File.WriteAllTextAsync(Path.Combine(version, "a.dll"), "1");
        var bus = new EventBus(1024);
        using var monitor = new FileMonitor(bus, new CheckerConfig());
        monitor.Start([version], []);
        monitor.Dispose(); // watcher mati: perubahan berikut "terlewat"
        bus.DrainAll();
        File.Delete(Path.Combine(version, "a.dll"));
        await File.WriteAllTextAsync(Path.Combine(version, "c.exe"), "baru");
        monitor.Rescan(version);
        var events = bus.DrainAll();
        Assert.Contains(events, o => o.EventType == EventTypes.FileDeleted && o.Get("detected_by") == "rescan");
        Assert.Contains(events, o => o.EventType == EventTypes.FileCreated && o.Get("detected_by") == "rescan");
    }

    private static PlatformServices Platform(FakeProcessSource src, FakeInspector insp, List<string>? dirs = null, List<IEventSource>? live = null) => new()
    {
        ProcessSource = src,
        ProcessInspector = insp,
        InstallDirectories = dirs ?? [],
        LiveSources = live ?? [],
    };

    private static string ReadShared(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        return new StreamReader(fs).ReadToEnd();
    }

    [Fact]
    public async Task Ctrl_C_stops_session_cleanly_and_writes_summary()
    {
        using var dir = new TempDir();
        var cfg = new CheckerConfig();
        cfg.Normalize();
        using var writer = ReportWriter.CreateNew(dir.Path, DateTimeOffset.Now, 1 << 20, 64 * 1024, TimeSpan.FromMilliseconds(200));
        var src = new FakeProcessSource();
        src.Processes.Add(new RawProcess(42, 1, "RobloxPlayerBeta.exe"));
        var insp = new FakeInspector();
        insp.Details[42] = new ProcessDetails(dir.File("RobloxPlayerBeta.exe"), DateTimeOffset.Now);
        using var session = new CheckerSession(new SessionOptions { Mode = CheckerMode.Basic, Config = cfg, Simulation = true },
            Platform(src, insp), writer, _ => { });
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2)); // setara Ctrl+C
        var result = await session.RunAsync(cts.Token);

        var text = ReadShared(writer.Path);
        Assert.StartsWith("USER_STOP", result.StopReason, StringComparison.Ordinal);
        Assert.Contains("RINGKASAN SESI", text);
        Assert.Contains("AKHIR LAPORAN", text);
        Assert.Contains("SIMULASI", text);
        Assert.Contains("CHECK_UNAVAILABLE module_enumeration", text);
        Assert.Equal(Conclusion.Incomplete, result.Conclusion);
        Assert.Contains("Pemeriksaan tidak lengkap", text);
    }

    [Fact]
    public async Task No_roblox_and_no_sysmon_reports_incomplete_not_clean()
    {
        using var dir = new TempDir();
        var cfg = new CheckerConfig();
        cfg.Normalize();
        using var writer = ReportWriter.CreateNew(dir.Path, DateTimeOffset.Now, 1 << 20, 64 * 1024, TimeSpan.FromMilliseconds(200));
        using var session = new CheckerSession(new SessionOptions { Mode = CheckerMode.Enhanced, Config = cfg, Duration = TimeSpan.FromSeconds(1) },
            Platform(new FakeProcessSource(), new FakeInspector()), writer, _ => { });
        var result = await session.RunAsync(CancellationToken.None);
        var text = ReadShared(writer.Path);
        Assert.Equal(Conclusion.Incomplete, result.Conclusion);
        Assert.Contains("tidak ada proses Roblox yang terlihat", text);
        Assert.Contains("sysmon_live: unavailable", text);
        Assert.Contains("historical_logs: unavailable", text);
    }

    [Fact]
    public async Task Report_limit_stops_session_and_keeps_summary_within_limit()
    {
        using var dir = new TempDir();
        var cfg = new CheckerConfig { ReportMaxMiB = 1 };
        cfg.Normalize();
        using var writer = ReportWriter.CreateNew(dir.Path, DateTimeOffset.Now, 1L << 20, 64 * 1024, TimeSpan.FromMilliseconds(200));
        var flood = new ScriptedSource("SIMULASI-flood", ctx => Task.Run(async () =>
        {
            for (var i = 0; i < 20_000 && !ctx.Bus.Reader.Completion.IsCompleted; i++)
            {
                ctx.Bus.TryPublish(new Observation { EventType = EventTypes.PipeConnected, Source = "SIMULASI", EventTime = DateTimeOffset.Now }
                    .With("pipe_name", "unik-" + i + new string('p', 200)));
                if (i % 500 == 0) await Task.Delay(5);
            }
        }));
        using var session = new CheckerSession(new SessionOptions { Mode = CheckerMode.Enhanced, Config = cfg, Simulation = true, Duration = TimeSpan.FromSeconds(30) },
            Platform(new FakeProcessSource(), new FakeInspector(), live: [flood]), writer, _ => { });
        var result = await session.RunAsync(CancellationToken.None);
        writer.Flush(true);
        Assert.StartsWith("REPORT_LIMIT", result.StopReason, StringComparison.Ordinal);
        Assert.True(new FileInfo(writer.Path).Length <= 1L << 20);
        var text = ReadShared(writer.Path);
        Assert.Contains("AKHIR LAPORAN", text);
        Assert.Contains("batas ukuran laporan tercapai", text);
    }

    [Fact]
    public async Task Session_with_synthetic_injection_reaches_review_conclusion()
    {
        using var dir = new TempDir();
        var cfg = new CheckerConfig();
        cfg.Normalize();
        using var writer = ReportWriter.CreateNew(dir.Path, DateTimeOffset.Now, 1 << 20, 64 * 1024, TimeSpan.FromMilliseconds(200));
        var robloxExe = @"C:\SIM\Roblox\Versions\version-SIM\RobloxPlayerBeta.exe";
        var script = new ScriptedSource("SIMULASI-sysmon", ctx =>
        {
            string Utc() => DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss.fff", System.Globalization.CultureInfo.InvariantCulture);
            foreach (var (id, d) in new (int, Dictionary<string, string?>)[]
            {
                (10, new() { ["UtcTime"] = Utc(), ["SourceProcessGUID"] = "{A}", ["SourceProcessId"] = "7", ["SourceImage"] = @"C:\SIM\a.exe",
                    ["TargetProcessGUID"] = "{R}", ["TargetProcessId"] = "9", ["TargetImage"] = robloxExe, ["GrantedAccess"] = "0x1F3FFF" }),
                (8, new() { ["UtcTime"] = Utc(), ["SourceProcessGuid"] = "{A}", ["SourceProcessId"] = "7", ["SourceImage"] = @"C:\SIM\a.exe",
                    ["TargetProcessGuid"] = "{R}", ["TargetProcessId"] = "9", ["TargetImage"] = robloxExe }),
            })
            {
                var o = ctx.Mapper.Map(id, d, DateTimeOffset.Now, EventOrigin.Simulation, "SIMULASI-Sysmon");
                if (o is not null) ctx.Bus.TryPublish(o);
            }
        });
        using var session = new CheckerSession(new SessionOptions { Mode = CheckerMode.Enhanced, Config = cfg, Simulation = true, Duration = TimeSpan.FromSeconds(2) },
            Platform(new FakeProcessSource(), new FakeInspector(), live: [script]), writer, _ => { });
        var result = await session.RunAsync(CancellationToken.None);
        var text = ReadShared(writer.Path);
        Assert.Equal(Conclusion.IndicationsToReview, result.Conclusion);
        Assert.Contains("| HIGH | SUSPECTED_INJECTION |", text);
        Assert.Contains("Indikasi perlu ditinjau", text);
        Assert.Contains("HIGH bukan konfirmasi cheat", text);
    }
}
