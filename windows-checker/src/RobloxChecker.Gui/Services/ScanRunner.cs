using System.Globalization;
using RobloxChecker.Core.Config;
using RobloxChecker.Core.Report;
using RobloxChecker.Core.Session;
using RobloxChecker.Simulation;

namespace RobloxChecker.Gui.Services;

/// <summary>Satu baris untuk panel console GUI.</summary>
internal sealed record LogLine(DateTimeOffset Time, string Level, string Text, bool Strong = false);

/// <summary>Duration null = Live monitoring: sesi berjalan sampai Stop (sama dengan CLI tanpa --duration).</summary>
internal sealed record ScanSettings(CheckerMode Mode, TimeSpan? Duration, string? Participant = null);

/// <summary>
/// Menjalankan satu sesi CheckerSession persis seperti CLI (opsi, writer, dan platform yang sama), lalu membaca laporannya.
/// Callback dipanggil dari thread latar; pemanggil yang memindahkan ke UI thread.
/// </summary>
internal sealed class ScanRunner
{
    private readonly ScanSettings _settings;
    private CancellationTokenSource? _cts;
    private volatile CheckerSession? _session;

    public ScanRunner(ScanSettings settings) => _settings = settings;

    /// <summary>Folder laporan pengganti (test). Null = Desktop → Documents → Temp seperti biasa.</summary>
    internal static string? OutputDirectoryOverride { get; set; }

    /// <summary>Di luar Windows hanya mode simulasi (sama seperti CLI --simulate).</summary>
    public static bool IsSimulation => !OperatingSystem.IsWindows();

    public event Action<LogLine>? Log;
    public event Action<ReportEvent>? Event;
    public event Action<string>? ReportCreated;

    public string? ReportPath { get; private set; }

    public void Stop() => _cts?.Cancel();

    /// <summary>Heartbeat engine scan (bukan UI): putaran pemeriksaan terakhir, jumlah putaran, dan batas macet. Null sebelum sesi mulai.</summary>
    public (DateTimeOffset? Last, long Cycles, TimeSpan StallThreshold)? Heartbeat =>
        _session is { } s ? (s.LastCycle, s.Cycles, s.StallThreshold) : null;

    public async Task<ScanResult> RunAsync()
    {
        _cts = new CancellationTokenSource();
        var simulate = IsSimulation;
        var config = CheckerConfig.Load(EmbeddedConfig.GuiConfigPath(), out var configWarnings);
        var indicators = IndicatorSet.Load(EmbeddedConfig.GuiIndicatorsPath(), out var indicatorWarnings);
        var baseline = TrustedBaseline.Load(null, out var baselineStatus);
        if (EmbeddedConfig.HasIgnoredOverrides())
            configWarnings.Add("GUI: file config/indicators di samping exe diabaikan; GUI selalu memakai config bawaan exe.");
        AddGuiResourceHeadroom(config, configWarnings);

        var writer = CreateWriter(config, simulate ? "SIMULASI" : null)
            ?? throw new IOException("The report file could not be created on the Desktop or in Documents.");
        ReportPath = writer.Path;
        ReportCreated?.Invoke(writer.Path);
        Emit("SYS", $"Report: {writer.Path}");

        string? dummyRoot = null;
        using var tailer = new ReportTailer(writer.Path);
        using var tailCts = new CancellationTokenSource();
        var tailTask = Task.Run(() => TailLoopAsync(tailer, tailCts.Token));
        SessionResult? result = null;
        try
        {
            PlatformServices platform;
            if (simulate)
            {
                dummyRoot = Path.Combine(Path.GetTempPath(), "RobloxChecker_SIMULASI_" + Environment.ProcessId.ToString(CultureInfo.InvariantCulture));
                platform = SimulatedPlatform.Create(dummyRoot, pidReuseAfter: TimeSpan.FromSeconds(25));
            }
            else
            {
                platform = CliBridge.BuildWindowsPlatform(config, _settings.Mode);
            }

            var options = new SessionOptions
            {
                Mode = _settings.Mode,
                Config = config,
                Indicators = indicators,
                IndicatorWarnings = indicatorWarnings,
                Baseline = baseline,
                BaselineStatus = baselineStatus,
                ConfigWarnings = configWarnings,
                Duration = _settings.Duration,
                Simulation = simulate,
                ToolVersion = CliBridge.Version,
                BuildStatus = CliBridge.BuildStatus,
                Participant = _settings.Participant,
            };
            using var session = new CheckerSession(options, platform, writer, line => Emit("SYS", line));
            _session = session;
            result = await Task.Run(() => session.RunAsync(_cts.Token)).ConfigureAwait(false);
        }
        finally
        {
            _session = null;
            writer.Dispose();
            if (writer.Failed) Emit("ERROR", "Report could not be written: " + writer.FailureReason);
            await tailCts.CancelAsync().ConfigureAwait(false);
            try { await tailTask.ConfigureAwait(false); } catch (OperationCanceledException) { }
            foreach (var line in tailer.ReadNewLines()) Forward(line);
            if (dummyRoot is not null)
            {
                try { Directory.Delete(dummyRoot, recursive: true); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
            }
            _cts.Dispose();
            _cts = null;
        }

        var (events, info, total) = ReportParser.ParseForResult(writer.Path);
        return ResultBuilder.Build(events, result, _settings.Mode.ToString(), writer.Path, simulate, info, total);
    }

    private async Task TailLoopAsync(ReportTailer tailer, CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(400));
        while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            foreach (var line in tailer.ReadNewLines()) Forward(line);
    }

    private void Forward(string line)
    {
        if (ReportParser.TryParseLine(line, out var ev)) Event?.Invoke(ev!);
    }

    private void Emit(string level, string text)
    {
        // Baris [REVIEW]/[HIGH] dari Processor sudah muncul lengkap lewat laporan; jangan dobel di console GUI.
        if (text.StartsWith("[REVIEW]", StringComparison.Ordinal) || text.StartsWith("[HIGH]", StringComparison.Ordinal)) return;
        if (string.IsNullOrWhiteSpace(text)) return;
        Log?.Invoke(new LogLine(DateTimeOffset.Now, level, text.Trim(), Strong: text.StartsWith("KESIMPULAN", StringComparison.Ordinal)));
    }

    /// <summary>Ruang tambahan untuk UI (log, gambar) di luar memori dasar yang diukur saat scan mulai.</summary>
    private const int GuiGrowthMiB = 120;
    /// <summary>Render UI (animasi progres, console) memakai CPU di proses yang sama.</summary>
    private const double GuiCpuPercent = 5.0;

    /// <summary>
    /// ResourceMonitor mengukur memori/CPU seluruh proses. Di GUI, Avalonia/Skia ikut terhitung sehingga tanpa penyesuaian
    /// checker bisa menunda pemeriksaan (soft limit) atau bahkan menghentikan sesi (hard limit). Batas dinaikkan sebesar
    /// overhead GUI yang terukur; anggaran untuk pemeriksaan itu sendiri tetap sama. Dicatat di laporan (CONFIG_WARNING).
    /// </summary>
    internal static void AddGuiResourceHeadroom(CheckerConfig config, List<string> warnings)
    {
        long baseline;
        using (var self = System.Diagnostics.Process.GetCurrentProcess())
            baseline = self.PrivateMemorySize64 > 0 ? self.PrivateMemorySize64 : self.WorkingSet64;
        var extra = (int)Math.Min(2048, baseline / (1024 * 1024)) + GuiGrowthMiB;
        config.MemorySoftLimitMiB = Math.Min(4096, config.MemorySoftLimitMiB + extra);
        config.MemoryHardLimitMiB = Math.Min(8192, Math.Max(config.MemorySoftLimitMiB, config.MemoryHardLimitMiB + extra));
        config.CpuSoftLimitPercent += GuiCpuPercent;
        warnings.Add(string.Create(CultureInfo.InvariantCulture,
            $"GUI: batas resource checker ditambah overhead GUI (+{extra} MiB memori, +{GuiCpuPercent:0.#}% CPU) → soft {config.MemorySoftLimitMiB} MiB, hard {config.MemoryHardLimitMiB} MiB, CPU {config.CpuSoftLimitPercent:0.#}%."));
    }

    /// <summary>Sama dengan Program.CreateWriter (parameter identik), tanpa prompt console: Desktop → Documents.</summary>
    private static ReportWriter? CreateWriter(CheckerConfig config, string? tag)
    {
        var candidates = new List<string?>
        {
            OutputDirectoryOverride,
            OutputDirectoryOverride is null ? DesktopResolver.Resolve(out _) : null,
            SafeFolder(Environment.SpecialFolder.MyDocuments),
            Path.GetTempPath(),
        };
        foreach (var dir in candidates.Where(d => !string.IsNullOrEmpty(d)).Distinct())
        {
            try
            {
                return ReportWriter.CreateNew(dir!, DateTimeOffset.Now, config.ReportMaxMiB * 1024L * 1024L, 64 * 1024,
                    TimeSpan.FromMilliseconds(config.FlushIntervalMs), tag);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { }
        }
        return null;
    }

    private static string? SafeFolder(Environment.SpecialFolder folder)
    {
        try
        {
            var path = Environment.GetFolderPath(folder, Environment.SpecialFolderOption.DoNotVerify);
            return Directory.Exists(path) ? path : null;
        }
        catch (PlatformNotSupportedException) { return null; }
    }
}
