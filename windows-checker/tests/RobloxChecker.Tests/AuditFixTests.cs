using System.Globalization;
using RobloxChecker.Core.Analysis;
using RobloxChecker.Core.Config;
using RobloxChecker.Core.Files;
using RobloxChecker.Core.Mapping;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Pipeline;
using RobloxChecker.Core.Session;
using Xunit;

namespace RobloxChecker.Tests;

/// <summary>Regresi untuk bug yang ditemukan saat audit RC (docs/AUDIT.md).</summary>
public class AuditFixTests
{
    private static readonly RobloxMatcher Matcher = new(new CheckerConfig().RobloxProcessNames);

    [Fact]
    public void Launcher_directory_is_never_treated_as_version_dir()
    {
        var bus = new EventBus(256);
        var src = new FakeProcessSource();
        var insp = new FakeInspector();
        src.Processes.Add(new RawProcess(10, 1, "RobloxPlayerLauncher.exe"));
        insp.Details[10] = new ProcessDetails(@"C:\Users\SIM\Downloads\RobloxPlayerLauncher.exe".Replace('\\', Path.DirectorySeparatorChar), DateTimeOffset.Now);
        src.Processes.Add(new RawProcess(11, 1, "RobloxPlayerBeta.exe"));
        insp.Details[11] = new ProcessDetails(Path.Combine("SIM", "Versions", "version-x", "RobloxPlayerBeta.exe"), DateTimeOffset.Now);
        var tracker = new ProcessTracker(src, insp, bus, Matcher, new ProcessRegistry(), new CheckerConfig());
        tracker.Reconcile(DateTimeOffset.Now, false);
        var dir = Assert.Single(tracker.RunningImageDirectories);
        Assert.EndsWith("version-x", dir, StringComparison.Ordinal);
    }

    [Fact]
    public void Check_unavailable_records_api_and_error_code_without_guessing_cause()
    {
        var bus = new EventBus(256);
        var src = new FakeProcessSource();
        src.Processes.Add(new RawProcess(42, 1, "RobloxPlayerBeta.exe"));
        var insp = new ApiFailInspector();
        var tracker = new ProcessTracker(src, insp, bus, Matcher, new ProcessRegistry(), new CheckerConfig());
        tracker.Reconcile(DateTimeOffset.Now, true);
        var o = Assert.Single(bus.DrainAll(), e => e.EventType == EventTypes.CheckUnavailable);
        Assert.Equal("CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32)", o.Get("api"));
        Assert.Equal("5", o.Get("win32_error"));
        Assert.DoesNotContain("Hyperion", string.Join(";", o.Evidence.Select(kv => kv.Value)), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("anti-cheat menolak", string.Join(";", o.Evidence.Select(kv => kv.Value)), StringComparison.OrdinalIgnoreCase);
    }

    private sealed class ApiFailInspector : IProcessInspector
    {
        public ProbeResult<ProcessDetails> GetDetails(int pid) =>
            ProbeResult<ProcessDetails>.Ok(new ProcessDetails(Path.Combine("SIM", "RobloxPlayerBeta.exe"), DateTimeOffset.Now));
        public ProbeResult<IReadOnlyList<ModuleInfo>> GetModules(int pid, int maxModules) =>
            ProbeResult<IReadOnlyList<ModuleInfo>>.Fail(ProbeStatus.AccessDenied, "SIMULASI",
                "CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32)", 5);
        public ProbeResult<MemoryMapSummary> GetMemoryMap(int pid, int maxRegions, TimeSpan budget, CancellationToken ct) =>
            ProbeResult<MemoryMapSummary>.Fail(ProbeStatus.AccessDenied, "SIMULASI", "OpenProcess(PROCESS_QUERY_INFORMATION)", 5);
    }

    [Fact]
    public void Merged_gap_events_still_count_all_missed_events()
    {
        var summary = new SummaryCollector();
        var first = new Observation { EventType = EventTypes.MonitoringGap, Source = "SIMULASI", EventTime = DateTimeOffset.Now, Category = EventCategory.Coverage }
            .With("count", "1");
        summary.Record(first, Severity.Info, "", true);
        summary.RecordRepeat(first, 40);
        Assert.Equal(40, summary.GapCount);
        Assert.Equal(40, summary.GapEvents);
    }

    [Fact]
    public void Historical_events_from_previous_checker_run_are_labeled_self()
    {
        var self = Path.Combine("tools", "RobloxChecker.exe");
        var m = new SysmonMapper(Matcher, IndicatorSet.Empty, new ProcessRegistry(), new RelevantActors(), 999, self);
        var o = m.Map(10, new Dictionary<string, string?>
        {
            ["UtcTime"] = DateTime.UtcNow.AddHours(-2).ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture),
            ["SourceProcessGUID"] = "{OLD}", ["SourceProcessId"] = "1234", ["SourceImage"] = self,
            ["TargetProcessGUID"] = "{R}", ["TargetProcessId"] = "9", ["TargetImage"] = @"C:\R\RobloxPlayerBeta.exe", ["GrantedAccess"] = "0x1000",
        }, DateTimeOffset.Now, EventOrigin.Historical);
        Assert.Equal(EventOrigin.CheckerSelf, o!.Origin);
    }

    [Fact]
    public async Task Validation_dir_events_are_real_watcher_events_marked_info()
    {
        using var dir = new TempDir();
        var bus = new EventBus(1024);
        using var monitor = new FileMonitor(bus, new CheckerConfig());
        Assert.Null(monitor.AddValidationDir(dir.Path));
        await Task.Delay(300);
        await File.WriteAllTextAsync(dir.File("uji.dll"), "VALIDASI");
        var events = await bus.WaitFor(l => l.Any(o => o.EventType is EventTypes.FileCreated or EventTypes.FileChanged), TimeSpan.FromSeconds(10));
        var e = events.First(o => o.EventType is EventTypes.FileCreated or EventTypes.FileChanged);
        Assert.Equal("validation_dir", e.Get("scope"));
        Assert.Equal(Severity.Info, new RuleEngine(IndicatorSet.Empty).Classify(e).Severity);
        Assert.Empty(monitor.WatchedVersionDirs);
    }
}

public class CheckUnavailableContractTests
{
    [Fact]
    public void Every_check_unavailable_has_api_field()
    {
        var bus = new EventBus(256);
        var tracker = new ProcessTracker(new FakeProcessSource { Throw = true }, new FakeInspector(), bus,
            new RobloxMatcher(new CheckerConfig().RobloxProcessNames), new ProcessRegistry(), new CheckerConfig());
        tracker.Reconcile(DateTimeOffset.Now, true);
        foreach (var o in bus.DrainAll().Where(e => e.EventType == EventTypes.CheckUnavailable))
            Assert.False(string.IsNullOrEmpty(o.Get("api")));
    }
}
