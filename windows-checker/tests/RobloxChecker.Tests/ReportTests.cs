using System.Text;
using RobloxChecker.Core.Analysis;
using RobloxChecker.Core.Config;
using RobloxChecker.Core.Files;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Pipeline;
using RobloxChecker.Core.Report;
using RobloxChecker.Core.Session;
using Xunit;

namespace RobloxChecker.Tests;

public class ReportTests
{
    [Fact]
    public void Sanitizer_prevents_forged_lines_and_columns()
    {
        var evil = "a\r\n2026-01-01 | E999999 | HIGH | FAKE\tx\u202Ey\u0000z";
        var clean = Sanitizer.Clean(evil, 512);
        Assert.DoesNotContain('\n', clean);
        Assert.DoesNotContain('\r', clean);
        Assert.DoesNotContain('|', clean);
        Assert.DoesNotContain('\u202E', clean);
        Assert.DoesNotContain('\0', clean);
        Assert.Contains("\\u202E", clean);
    }

    [Fact]
    public void Sanitizer_truncates_long_fields()
    {
        var clean = Sanitizer.Clean(new string('x', 5000), 100);
        Assert.True(clean.Length < 200);
        Assert.Contains("dipotong", clean);
    }

    [Fact]
    public void PathRedactor_hides_profile_prefix()
    {
        var r = new PathRedactor(true, @"C:\Users\Budi");
        Assert.Equal(@"%USERPROFILE%\AppData\x.exe; %USERPROFILE%\y", r.Redact(@"C:\users\budi\AppData\x.exe; C:\Users\Budi\y"));
    }

    [Fact]
    public void Writer_never_overwrites_existing_report()
    {
        using var dir = new TempDir();
        var now = new DateTimeOffset(2026, 11, 20, 10, 0, 0, TimeSpan.FromHours(7));
        File.WriteAllText(Path.Combine(dir.Path, ReportWriter.BuildFileName(now)), "bukti lama");
        using var w = ReportWriter.CreateNew(dir.Path, now, 1 << 20, 4096, TimeSpan.FromSeconds(1));
        Assert.EndsWith("_2.txt", w.Path);
        Assert.Equal("bukti lama", File.ReadAllText(Path.Combine(dir.Path, ReportWriter.BuildFileName(now))));
    }

    [Fact]
    public void Writer_fails_cleanly_on_unwritable_directory()
    {
        Assert.ThrowsAny<IOException>(() =>
            ReportWriter.CreateNew(Path.Combine(Path.GetTempPath(), "tidak_ada_" + Guid.NewGuid().ToString("N")),
                DateTimeOffset.Now, 1 << 20, 4096, TimeSpan.FromSeconds(1)));
    }

    [Fact]
    public void Writer_reports_failure_instead_of_claiming_success()
    {
        using var dir = new TempDir();
        var w = ReportWriter.CreateNew(dir.Path, DateTimeOffset.Now, 1 << 20, 4096, TimeSpan.FromSeconds(1));
        w.Dispose(); // simulasi stream mati
        Assert.False(w.WriteLine("x", urgent: true));
        Assert.True(w.Failed);
        Assert.NotNull(w.FailureReason);
    }

    [Fact]
    public void Writer_size_limit_keeps_reserve_for_summary()
    {
        using var dir = new TempDir();
        const long max = 64 * 1024;
        using var w = ReportWriter.CreateNew(dir.Path, DateTimeOffset.Now, max, 8 * 1024, TimeSpan.FromSeconds(1));
        var hit = false;
        w.LimitHit += () => hit = true;
        var line = new string('x', 500);
        var written = 0;
        while (w.WriteLine(line, false)) written++;
        Assert.True(hit);
        Assert.True(w.LimitReached);
        Assert.True(w.WriteReservedLine("RINGKASAN: berhenti karena batas laporan"));
        w.Flush(true);
        Assert.True(new FileInfo(w.Path).Length <= max);
        Assert.True(written > 50);
    }

    [Fact]
    public void Writer_flushes_urgent_lines_immediately()
    {
        using var dir = new TempDir();
        using var w = ReportWriter.CreateNew(dir.Path, DateTimeOffset.Now, 1 << 20, 4096, TimeSpan.FromSeconds(60));
        w.WriteLine("biasa", urgent: false);
        Assert.Equal(0, ReadShared(w.Path).Length);
        w.WriteLine("HIGH", urgent: true);
        Assert.Contains("HIGH", ReadShared(w.Path));
    }

    private static string ReadShared(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var sr = new StreamReader(fs, Encoding.UTF8);
        return sr.ReadToEnd();
    }

    [Fact]
    public void Full_queue_is_reported_as_monitoring_gap_with_count()
    {
        using var dir = new TempDir();
        var bus = new EventBus(256);
        for (var i = 0; i < 1000; i++)
        {
            var o = new Observation { EventType = EventTypes.NetworkConnectionObserved, Source = "SIMULASI", EventTime = DateTimeOffset.Now };
            bus.TryPublish(o.With("i", i.ToString()));
        }
        Assert.Equal(744, bus.Dropped);

        var (processor, writer) = NewProcessor(dir, bus);
        processor.Drain(TimeSpan.FromSeconds(5));
        writer.Flush(true);
        var text = ReadShared(writer.Path);
        Assert.Contains("MONITORING_GAP", text);
        Assert.Contains("count=744", text);
        writer.Dispose();
    }

    [Fact]
    public void Duplicate_burst_is_merged_with_count_and_first_last()
    {
        using var dir = new TempDir();
        var bus = new EventBus(4096);
        for (var i = 0; i < 1500; i++)
            bus.TryPublish(new Observation { EventType = EventTypes.PipeConnected, Source = "SIMULASI", EventTime = DateTimeOffset.Now }.With("pipe_name", "\\sim"));
        var (processor, writer) = NewProcessor(dir, bus);
        processor.Drain(TimeSpan.FromSeconds(5));
        writer.Flush(true);
        var lines = ReadShared(writer.Path).Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        Assert.Single(lines, l => l.Contains("| PIPE_CONNECTED |"));
        var repeat = Assert.Single(lines, l => l.Contains("REPEAT_SUMMARY"));
        Assert.Contains("count=1500", repeat);
        Assert.Contains("first=", repeat);
        Assert.Contains("last=", repeat);
        writer.Dispose();
    }

    internal static (Processor, ReportWriter) NewProcessor(TempDir dir, EventBus bus)
    {
        var writer = ReportWriter.CreateNew(dir.Path, DateTimeOffset.Now, 10 << 20, 64 * 1024, TimeSpan.FromSeconds(1));
        var hash = new HashWorker(16, TimeSpan.Zero, new FileIdentityCache(16, TimeSpan.FromMinutes(1)), new NullSignatureVerifier(), (_, _) => { });
        var processor = new Processor(bus, new RuleEngine(IndicatorSet.Empty), new Deduplicator(TimeSpan.FromSeconds(60), 1000),
            new Correlator(TimeSpan.FromSeconds(120), TimeSpan.FromSeconds(30), 1000), writer,
            new ReportFormatter(512, new PathRedactor(false)), hash, new SummaryCollector(), _ => { }, TimeSpan.FromSeconds(30));
        return (processor, writer);
    }
}
