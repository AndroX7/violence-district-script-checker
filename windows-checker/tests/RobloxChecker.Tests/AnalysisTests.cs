using System.Globalization;
using RobloxChecker.Core.Analysis;
using RobloxChecker.Core.Config;
using RobloxChecker.Core.Mapping;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Pipeline;
using RobloxChecker.Core.Session;
using Xunit;

namespace RobloxChecker.Tests;

public class AnalysisTests
{
    private const string Roblox = @"C:\Users\SIM\AppData\Local\Roblox\Versions\version-SIM\RobloxPlayerBeta.exe";
    private static readonly RobloxMatcher Matcher = new(new CheckerConfig().RobloxProcessNames);

    private static Observation Access(string actor, string target, DateTimeOffset t, string rights, string id) =>
        new Observation
        {
            EventType = EventTypes.ProcessAccessObserved, Source = "SIMULASI", EventTime = t, EventId = id,
            Actor = new ProcessIdentity(7, null, actor), ActorImage = @"C:\SIM\a.exe",
            Subject = new ProcessIdentity(9, null, target), SubjectImage = Roblox,
        }.With("granted_access", rights);

    private static Observation Thread(string actor, string target, DateTimeOffset t, string id) => new()
    {
        EventType = EventTypes.RemoteThreadObserved, Source = "SIMULASI", EventTime = t, EventId = id,
        Actor = new ProcessIdentity(7, null, actor), ActorImage = @"C:\SIM\a.exe",
        Subject = new ProcessIdentity(9, null, target), SubjectImage = Roblox,
    };

    [Fact]
    public void Injection_requires_thread_and_write_access_from_same_actor()
    {
        var c = new Correlator(TimeSpan.FromSeconds(120), TimeSpan.FromSeconds(30), 100);
        var now = DateTimeOffset.Now;
        Assert.Empty(c.Add(Access("A", "R", now, "0x1410", "E1"), now));        // hak baca saja
        Assert.Empty(c.Add(Thread("A", "R", now, "E2"), now));                  // thread tanpa akses tulis
        var found = c.Add(Access("A", "R", now.AddSeconds(5), "0x1F3FFF", "E3"), now);
        var f = Assert.Single(found);
        Assert.Equal(EventTypes.SuspectedInjection, f.EventType);
        Assert.Equal("E2", f.Get("remote_thread_event"));
        Assert.Equal("E3", f.Get("process_access_event"));
        Assert.Empty(c.Add(Thread("A", "R", now.AddSeconds(6), "E4"), now));    // satu temuan per pasangan per jendela
    }

    [Fact]
    public void Different_actor_or_outside_window_does_not_correlate()
    {
        var c = new Correlator(TimeSpan.FromSeconds(60), TimeSpan.FromSeconds(30), 100);
        var now = DateTimeOffset.Now;
        c.Add(Thread("A", "R", now, "E1"), now);
        Assert.Empty(c.Add(Access("B", "R", now, "0x20", "E2"), now));
        Assert.Empty(c.Add(Access("A", "R", now.AddSeconds(61), "0x20", "E3"), now.AddSeconds(61)));
    }

    [Fact]
    public void Late_event_within_window_still_correlates_by_event_time()
    {
        var c = new Correlator(TimeSpan.FromSeconds(120), TimeSpan.FromSeconds(30), 100);
        var now = DateTimeOffset.Now;
        c.Add(Thread("A", "R", now, "E1"), now);
        // Diterima 40 dtk kemudian, waktu kejadiannya 10 dtk sebelum thread.
        Assert.Single(c.Add(Access("A", "R", now.AddSeconds(-10), "0x20", "E2"), now.AddSeconds(40)));
    }

    [Fact]
    public void Checker_self_activity_is_never_correlated()
    {
        var c = new Correlator(TimeSpan.FromSeconds(120), TimeSpan.FromSeconds(30), 100);
        var now = DateTimeOffset.Now;
        var t = Thread("A", "R", now, "E1");
        t.Origin = EventOrigin.CheckerSelf;
        var a = Access("A", "R", now, "0x20", "E2");
        a.Origin = EventOrigin.CheckerSelf;
        c.Add(t, now);
        Assert.Empty(c.Add(a, now));
    }

    [Fact]
    public void Registry_resolves_reused_pid_by_event_time()
    {
        var r = new ProcessRegistry();
        var t0 = DateTimeOffset.Now.AddMinutes(-10);
        r.Register(100, t0, null, "old.exe");
        r.MarkExited(new ProcessIdentity(100, t0), t0.AddMinutes(2));
        var t1 = t0.AddMinutes(5);
        r.Register(100, t1, null, "new.exe");
        Assert.Equal(t0, r.Resolve(100, null, t0.AddMinutes(1))!.StartTime);
        Assert.Equal(t1, r.Resolve(100, null, t1.AddMinutes(1))!.StartTime);
        Assert.Null(r.Resolve(100, null, t0.AddMinutes(3.5)));
    }

    [Fact]
    public void Tracker_detects_pid_reuse_as_exit_plus_new_process()
    {
        var bus = new EventBus(1024);
        var src = new FakeProcessSource();
        var insp = new FakeInspector();
        var reg = new ProcessRegistry();
        var tracker = new ProcessTracker(src, insp, bus, Matcher, reg, new CheckerConfig());
        var t0 = DateTimeOffset.Now.AddMinutes(-5);
        src.Processes.Add(new RawProcess(42, 1, "RobloxPlayerBeta.exe"));
        insp.Details[42] = new ProcessDetails(Roblox, t0);
        tracker.Reconcile(DateTimeOffset.Now, checkModules: false);
        insp.Details[42] = new ProcessDetails(Roblox, t0.AddMinutes(4)); // PID sama, waktu mulai beda
        tracker.Reconcile(DateTimeOffset.Now, checkModules: false);

        var events = bus.DrainAll();
        Assert.Equal(2, events.Count(e => e.EventType == EventTypes.ProcessSeen));
        var exit = Assert.Single(events, e => e.EventType == EventTypes.ProcessExited);
        Assert.Contains("dipakai ulang", exit.Get("reason"));
        Assert.Equal(2, tracker.TotalSeen);
    }

    [Fact]
    public void Tracker_reports_access_denied_once_and_continues()
    {
        var bus = new EventBus(1024);
        var src = new FakeProcessSource();
        var insp = new FakeInspector { ModuleStatus = ProbeStatus.AccessDenied };
        var tracker = new ProcessTracker(src, insp, bus, Matcher, new ProcessRegistry(), new CheckerConfig { ModuleRecheckSeconds = 15 });
        src.Processes.Add(new RawProcess(42, 1, "RobloxPlayerBeta.exe"));
        insp.Details[42] = new ProcessDetails(Roblox, DateTimeOffset.Now.AddMinutes(-1));
        var now = DateTimeOffset.Now;
        tracker.Reconcile(now, true);
        tracker.Reconcile(now.AddSeconds(20), true);
        var events = bus.DrainAll();
        var unavailable = Assert.Single(events, e => e.EventType == EventTypes.CheckUnavailable);
        Assert.Equal("module_enumeration", unavailable.Get("check"));
        Assert.Equal(2, tracker.ModuleChecksUnavailable);
    }

    [Fact]
    public void Tracker_snapshot_failure_is_check_unavailable_not_crash()
    {
        var bus = new EventBus(64);
        var tracker = new ProcessTracker(new FakeProcessSource { Throw = true }, new FakeInspector(), bus, Matcher, new ProcessRegistry(), new CheckerConfig());
        tracker.Reconcile(DateTimeOffset.Now, true);
        Assert.Single(bus.DrainAll(), e => e.EventType == EventTypes.CheckUnavailable);
    }

    private static SysmonMapper Mapper(IndicatorSet? ind = null) =>
        new(Matcher, ind ?? IndicatorSet.Empty, new ProcessRegistry(), new RelevantActors(), selfPid: 555, selfImage: @"C:\tools\RobloxChecker.exe");

    private static string Utc() => DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture);

    [Fact]
    public void Mapper_drops_events_unrelated_to_roblox()
    {
        var o = Mapper().Map(10, new Dictionary<string, string?>
        {
            ["UtcTime"] = Utc(), ["SourceProcessId"] = "1", ["SourceImage"] = @"C:\x.exe", ["TargetProcessId"] = "2",
            ["TargetImage"] = @"C:\Windows\notepad.exe", ["GrantedAccess"] = "0x1FFFFF",
        }, DateTimeOffset.Now, EventOrigin.Live);
        Assert.Null(o);
    }

    [Fact]
    public void Mapper_labels_checker_own_access_and_ignores_self_access()
    {
        var m = Mapper();
        var self = m.Map(10, new Dictionary<string, string?>
        {
            ["UtcTime"] = Utc(), ["SourceProcessGUID"] = "{S}", ["SourceProcessId"] = "555", ["SourceImage"] = @"C:\tools\RobloxChecker.exe",
            ["TargetProcessGUID"] = "{R}", ["TargetProcessId"] = "9", ["TargetImage"] = Roblox, ["GrantedAccess"] = "0x1000",
        }, DateTimeOffset.Now, EventOrigin.Live);
        Assert.Equal(EventOrigin.CheckerSelf, self!.Origin);
        Assert.Equal(Severity.Info, new RuleEngine(IndicatorSet.Empty).Classify(self).Severity);

        var own = m.Map(10, new Dictionary<string, string?>
        {
            ["UtcTime"] = Utc(), ["SourceProcessGUID"] = "{R}", ["SourceProcessId"] = "9", ["SourceImage"] = Roblox,
            ["TargetProcessGUID"] = "{R}", ["TargetProcessId"] = "9", ["TargetImage"] = Roblox, ["GrantedAccess"] = "0x1FFFFF",
        }, DateTimeOffset.Now, EventOrigin.Live);
        Assert.Null(own);
    }

    [Fact]
    public void Mapper_never_keeps_command_line()
    {
        var o = Mapper().Map(1, new Dictionary<string, string?>
        {
            ["UtcTime"] = Utc(), ["ProcessGuid"] = "{R}", ["ProcessId"] = "9", ["Image"] = Roblox, ["CommandLine"] = "--token RAHASIA",
        }, DateTimeOffset.Now, EventOrigin.Live);
        Assert.DoesNotContain(o!.Evidence, kv => kv.Value.Contains("RAHASIA", StringComparison.Ordinal));
    }

    [Fact]
    public void Windows10Universal_only_counts_when_package_is_roblox()
    {
        Assert.False(Matcher.IsRobloxImage(@"C:\Program Files\WindowsApps\Microsoft.Photos\Windows10Universal.exe"));
        Assert.True(Matcher.IsRobloxImage(@"C:\Program Files\WindowsApps\ROBLOXCORPORATION.ROBLOX_2.6\Windows10Universal.exe"));
    }

    [Fact]
    public void Unsigned_or_unknown_location_alone_is_not_an_indication()
    {
        var rules = new RuleEngine(IndicatorSet.Empty);
        var o = new Observation { EventType = EventTypes.ImageLoadObserved, Source = "SIMULASI", EventTime = DateTimeOffset.Now }
            .With("image_loaded", @"C:\Users\x\Downloads\weird.dll").With("signed", "false");
        Assert.Equal(Severity.Info, rules.Classify(o).Severity);
        var m = new Observation { EventType = EventTypes.ModuleSeen, Source = "SIMULASI", EventTime = DateTimeOffset.Now }.With("path", @"C:\Temp\x.dll");
        Assert.Equal(Severity.Info, rules.Classify(m).Severity);
    }

    [Fact]
    public void Indicator_name_match_is_review_hash_match_is_high_historical_capped()
    {
        var set = new IndicatorSet();
        set.Add(new IndicatorEntry { Id = "SIM-1", Type = "file_name", Value = "sim_tool.exe", Source = "SIMULASI", Date = "2026-01-01", Reason = "uji" });
        set.Add(new IndicatorEntry { Id = "SIM-2", Type = "sha256", Value = new string('A', 64), Source = "SIMULASI", Date = "2026-01-01", Reason = "uji" });
        var rules = new RuleEngine(set);

        var byName = new Observation { EventType = EventTypes.ProcessCreateObserved, Source = "SIMULASI", EventTime = DateTimeOffset.Now }.With("image", @"C:\x\sim_tool.exe");
        Assert.Equal(Severity.Review, rules.Classify(byName).Severity);

        var byHash = new Observation { EventType = EventTypes.ModuleIdentity, Source = "SIMULASI", EventTime = DateTimeOffset.Now }.With("sha256", new string('a', 64));
        var v = rules.Classify(byHash);
        Assert.Equal(Severity.High, v.Severity);
        Assert.Contains("BUKAN otomatis", v.Interpretation);

        var hist = new Observation { EventType = EventTypes.ProcessCreateObserved, Source = "SIMULASI", EventTime = DateTimeOffset.Now, Origin = EventOrigin.Historical }
            .With("sha256", new string('A', 64));
        Assert.Equal(Severity.Review, rules.Classify(hist).Severity);
    }

    [Fact]
    public void Indicators_without_provenance_are_rejected_and_empty_file_works()
    {
        using var dir = new TempDir();
        var path = dir.File("ind.json");
        File.WriteAllText(path, """
            { "version": "SIM", "indicators": [
              { "id": "ok", "type": "sha256", "value": "%HASH%", "source": "SIMULASI", "date": "2026-01-01", "reason": "uji" },
              { "id": "nosrc", "type": "file_name", "value": "x.exe", "date": "2026-01-01", "reason": "uji" },
              { "id": "badhash", "type": "sha256", "value": "123", "source": "s", "date": "2026-01-01", "reason": "uji" },
              { "id": "baddate", "type": "file_name", "value": "y.exe", "source": "s", "date": "kemarin", "reason": "uji" }
            ]}
            """.Replace("%HASH%", new string('b', 64), StringComparison.Ordinal));
        var set = IndicatorSet.Load(path, out var rejected);
        Assert.Equal(1, set.Count);
        Assert.Equal(3, rejected.Count);

        var empty = dir.File("empty.json");
        File.WriteAllText(empty, """{ "indicators": [] }""");
        Assert.Equal(0, IndicatorSet.Load(empty, out var none).Count);
        Assert.Empty(none);
        Assert.Equal(0, IndicatorSet.Load(dir.File("tidak_ada.json"), out _).Count);
    }

    [Fact]
    public void Config_values_are_clamped_to_safe_bounds()
    {
        var c = new CheckerConfig { ProcessReconcileSeconds = 0, ModuleRecheckSeconds = 1, EventQueueCapacity = 10, MemoryScanIntervalSeconds = 1 };
        var warnings = c.Normalize();
        Assert.Equal(5, c.ProcessReconcileSeconds);
        Assert.Equal(15, c.ModuleRecheckSeconds);
        Assert.Equal(256, c.EventQueueCapacity);
        Assert.Equal(60, c.MemoryScanIntervalSeconds);
        Assert.Equal(4, warnings.Count);
    }
}
