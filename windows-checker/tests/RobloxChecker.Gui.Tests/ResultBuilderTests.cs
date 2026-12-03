using RobloxChecker.Core.Model;
using RobloxChecker.Core.Session;
using RobloxChecker.Gui.Services;
using Xunit;

namespace RobloxChecker.Gui.Tests;

public class ReportParserTests
{
    [Fact]
    public void ParsesSampleReport()
    {
        var events = ReportParser.ParseFile(Fixture.SampleReport);

        Assert.True(events.Count > 40);
        var injection = Assert.Single(events, e => e.EventType == EventTypes.SuspectedInjection);
        Assert.Equal(Severity.High, injection.Severity);
        Assert.Equal(EventOrigin.Simulation, injection.Origin);
        Assert.Equal(@"C:\SIMULASI\sim_actor.exe", injection.Get("actor_image"));
        Assert.Equal("120", injection.Get("window_s"));
        Assert.Contains(events, e => e.IsEnrichment && e.EventType == EventTypes.FileIdentity);
        Assert.Contains(events, e => e.Origin == EventOrigin.Historical);
        Assert.Contains(events, e => e.Origin == EventOrigin.CheckerSelf);
    }

    [Fact]
    public void IgnoresHeaderAndSummaryLines()
    {
        Assert.False(ReportParser.TryParseLine("==== Roblox Check Report (Violence District) ====", out _));
        Assert.False(ReportParser.TryParseLine("Timestamp | Received | Written | EventId | Severity | EventType | Source | Evidence | Interpretation", out _));
        Assert.False(ReportParser.TryParseLine("KESIMPULAN: ada indikasi yang perlu ditinjau", out _));
    }

    [Fact]
    public void EvidenceValuesKeepCommasAndEquals()
    {
        var ev = ReportParser.ParseEvidence("subject=pid=4242,start=2026-11-20T23:39:51.985+07:00; path=C:\\a b\\x.exe; note=a; b");
        Assert.Equal("pid=4242,start=2026-11-20T23:39:51.985+07:00", ev[0].Value);
        Assert.Equal("C:\\a b\\x.exe", ev[1].Value);
        Assert.Equal("a; b", ev[2].Value);
    }
}

public class ResultBuilderTests
{
    [Fact]
    public void SampleReportIsSuspectWithExecutorFromInjectionActor()
    {
        var events = ReportParser.ParseFile(Fixture.SampleReport);
        var result = ResultBuilder.Build(events, null, "Enhanced", Fixture.SampleReport, simulation: true);

        Assert.Equal(Verdict.Suspect, result.Verdict);
        Assert.Equal(1, result.High);
        var exe = Assert.Single(result.Executors);
        Assert.Equal("Sim_actor", exe.Name);
        Assert.True(exe.IsRunning);
        Assert.Contains(exe.Signals, s => s.Letter == 'D');
        Assert.Equal(10, result.Checks.Count);
        Assert.Equal(CheckState.Flag, result.Checks.Single(c => c.Key == "memory").State);
        // Laporan contoh lama belum punya network_checks/SESSION_COVERAGE: Network "tidak tersedia", uptime tetap lulus.
        Assert.Equal(CheckState.NotAvailable, result.Checks.Single(c => c.Key == "network").State);
        Assert.Equal(CheckState.Pass, result.Checks.Single(c => c.Key == "uptime").State);
    }

    [Fact]
    public void CleanWhenSessionSaysNoIndicators()
    {
        var events = new[] { Fixture.Line("INFO", EventTypes.ProcessSeen, "Process", "name=RobloxPlayerBeta.exe") };
        var result = ResultBuilder.Build(events, new SessionResult(Conclusion.NoIndicatorsInScope, "DURATION_ELAPSED", "r.txt", true), "Basic", "r.txt", false);

        Assert.Equal(Verdict.Clean, result.Verdict);
        Assert.Empty(result.Executors);
        Assert.All(result.Checks.Where(c => c.Key is "executors" or "memory"), c => Assert.NotEqual(CheckState.Flag, c.State));
    }

    [Fact]
    public void SingleOverlaySignalIsReviewButNotAnExecutor()
    {
        var events = new[]
        {
            Fixture.Line("REVIEW", EventTypes.OverlayOverRoblox, "ExecutorSignals",
                @"actor=pid=900,start=unknown; actor_image=%USERPROFILE%\AppData\Local\CrosshairX\CrosshairX.exe; actor_name=CrosshairX.exe"),
        };
        var result = ResultBuilder.Build(events, new SessionResult(Conclusion.IndicationsToReview, "", "r.txt", true), "Enhanced", "r.txt", false);

        Assert.Equal(Verdict.NeedsReview, result.Verdict);
        Assert.Empty(result.Executors);
        var finding = Assert.Single(result.Findings);
        Assert.Contains("CrosshairX", finding.Why, StringComparison.Ordinal);
    }

    [Fact]
    public void LoaderTrailHasDownloadSourceLocationAndScriptUrl()
    {
        const string root = @"%USERPROFILE%\AppData\Local\Solara";
        const string exe = root + @"\Solara.exe";
        var events = new[]
        {
            Fixture.Line("HIGH", EventTypes.ExecutorBehaviorSuspected, "ExecutorCorrelator",
                $"actor=pid=9132,start=2026-11-30T20:09:12.000+07:00; actor_image={exe}; level=high; signals=A:koneksi localhost ke Roblox + B:pola folder executor + D:akses tulis/thread ke Roblox"),
            Fixture.Line("REVIEW", EventTypes.ExecutorFolderPattern, "ExecutorSignals",
                $"actor=pid=9132,start=2026-11-30T20:09:12.000+07:00; actor_image={exe}; executor_root={root}; markers=autoexec, workspace"),
            Fixture.Line("INFO", EventTypes.ExecutableProvenance, "ExecutorSignals",
                $"actor=pid=9132,start=unknown; actor_image={exe}; name=Solara.exe; exists=yes; signature=NotSigned; motw_zone=3 (internet); downloaded_from=https://example.test/SolaraBootstrapper.exe; suspicious=yes"),
            Fixture.Line("REVIEW", EventTypes.ExecutorScriptCaptured, "ExecutorScripts",
                $"executor_root={root}; relative=workspace\\vd_hub.lua; path={root}\\workspace\\vd_hub.lua; preview=loadstring(game:HttpGet(\"https://raw.example.test/hub/loader.lua\"))() ⏎ print(1)"),
        };
        var result = ResultBuilder.Build(events, new SessionResult(Conclusion.IndicationsToReview, "", "r.txt", true), "Enhanced", "r.txt", false);

        Assert.Equal(Verdict.Suspect, result.Verdict);
        var solara = Assert.Single(result.Executors);
        Assert.Equal("Solara", solara.Name);
        Assert.True(solara.IsRunning);
        Assert.Equal(9132, solara.Pid);
        Assert.Equal(new[] { 'D', 'A', 'B', 'C' }, solara.Signals.Select(s => s.Letter));

        Assert.Equal(3, solara.Trail.Count);
        Assert.Equal("https://example.test/SolaraBootstrapper.exe", solara.Trail[0].Url);
        Assert.Equal(exe, solara.Trail[1].Text);
        Assert.Contains(solara.Trail[1].Facts, f => f.Key == "Signature" && f.Bad);
        Assert.Equal("https://raw.example.test/hub/loader.lua", solara.Trail[2].Url);
        Assert.Contains(solara.Trail[2].Facts, f => f.Value.Contains("loadstring", StringComparison.Ordinal));
    }

    [Fact]
    public void CaptureHiddenOverlayBecomesExecutorAndRobloxLogUrlFillsTrail()
    {
        const string exe = @"%USERPROFILE%\Downloads\menu\menu.exe";
        const string actor = "actor=pid=4100,start=2026-11-30T20:01:00.000+07:00";
        var events = new[]
        {
            Fixture.Line("REVIEW", EventTypes.OverlayOverRoblox, "ExecutorSignals",
                $"{actor}; actor_image={exe}; actor_name=menu.exe; flags=TOPMOST|LAYERED|TRANSPARENT; capture_hidden=yes; display_affinity=WDA_EXCLUDEFROMCAPTURE; signature=NotSigned"),
            Fixture.Line("REVIEW", EventTypes.ExecutorBehaviorSuspected, "ExecutorCorrelator",
                $"{actor}; actor_image={exe}; level=review; signals=U:overlay di atas Roblox (disembunyikan dari capture)"),
            Fixture.Line("REVIEW", EventTypes.RobloxLogExecutorTrace, "RobloxLogs",
                "log_file=0.650_Player_last.log; line_time=2026-11-30T20:05:00.000+07:00; apis=loadstring(game:HttpGet); url=https://raw.example.test/vd/hub.lua; excerpt=loadstring(game:HttpGet(\"https://raw.example.test/vd/hub.lua\"))()"),
        };
        var result = ResultBuilder.Build(events, new SessionResult(Conclusion.IndicationsToReview, "", "r.txt", true), "Enhanced", "r.txt", false);

        Assert.Equal(Verdict.NeedsReview, result.Verdict);
        var menu = Assert.Single(result.Executors);
        Assert.Equal("Overlay hidden from capture", Assert.Single(menu.Signals, s => s.Letter == 'U').Label);
        var script = Assert.Single(menu.Trail, t => t.Kind == TrailKind.Script);
        Assert.Equal("https://raw.example.test/vd/hub.lua", script.Url);
        Assert.Contains(result.Findings, f => f.Why.Contains("screen share", StringComparison.Ordinal));
        Assert.Contains(result.Findings, f => f.Why.Contains("loadstring", StringComparison.Ordinal));
    }

    [Fact]
    public void IncompleteWhenSessionIncompleteAndNoFindings()
    {
        var result = ResultBuilder.Build([], new SessionResult(Conclusion.Incomplete, "WRITER_FAILED", "r.txt", false), "Basic", "r.txt", false);
        Assert.Equal(Verdict.Incomplete, result.Verdict);
        Assert.False(result.ReportComplete);
    }
}

internal static class Fixture
{
    public static string SampleReport => Path.Combine(AppContext.BaseDirectory, "Fixtures", "SAMPLE_REPORT_SIMULASI.txt");

    private static int _id;

    public static ReportEvent Line(string severity, string type, string source, string evidence, string interpretation = "catatan checker")
    {
        var ts = "2026-11-30T20:15:08.106+07:00";
        var line = $"{ts} | {ts} | {ts} | E{Interlocked.Increment(ref _id):D6} | {severity} | {type} | {source} | {evidence} | {interpretation}";
        Assert.True(ReportParser.TryParseLine(line, out var ev), line);
        return ev!;
    }
}

public class ResultParsingTests
{
    [Fact]
    public void FilteredParseGivesSameVerdictAndCountsAsFullParse()
    {
        var full = ResultBuilder.Build(ReportParser.ParseFile(Fixture.SampleReport), null, "Enhanced", Fixture.SampleReport, true);
        var (events, info, total) = ReportParser.ParseForResult(Fixture.SampleReport);
        var filtered = ResultBuilder.Build(events, null, "Enhanced", Fixture.SampleReport, true, info, total);

        Assert.True(events.Count < ReportParser.ParseFile(Fixture.SampleReport).Count);
        Assert.Equal(full.Verdict, filtered.Verdict);
        Assert.Equal(full.High, filtered.High);
        Assert.Equal(full.Review, filtered.Review);
        Assert.Equal(full.Info, filtered.Info);
        Assert.Equal(full.TotalEvents, filtered.TotalEvents);
        Assert.Equal(full.Executors.Select(e => e.Name), filtered.Executors.Select(e => e.Name));
        Assert.Equal(full.Findings.Count, filtered.Findings.Count);
    }

    [Fact]
    public void GuiHeadroomRaisesLimitsAndIsReported()
    {
        var config = new RobloxChecker.Core.Config.CheckerConfig();
        var warnings = new List<string>();
        ScanRunner.AddGuiResourceHeadroom(config, warnings);

        Assert.True(config.MemorySoftLimitMiB > 150 + 100);
        Assert.True(config.MemoryHardLimitMiB >= config.MemorySoftLimitMiB);
        Assert.Equal(8.0, config.CpuSoftLimitPercent, 3);
        Assert.Contains(warnings, w => w.StartsWith("GUI: batas resource", StringComparison.Ordinal));
    }
}
