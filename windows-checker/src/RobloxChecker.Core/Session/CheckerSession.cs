using System.Globalization;
using System.Text;
using RobloxChecker.Core.Analysis;
using RobloxChecker.Core.Config;
using RobloxChecker.Core.Files;
using RobloxChecker.Core.Mapping;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Monitoring;
using RobloxChecker.Core.Pipeline;
using RobloxChecker.Core.Report;

namespace RobloxChecker.Core.Session;

public sealed class SessionOptions
{
    public required CheckerMode Mode { get; init; }
    public required CheckerConfig Config { get; init; }
    public IndicatorSet Indicators { get; init; } = IndicatorSet.Empty;
    public List<string> IndicatorWarnings { get; init; } = [];
    public TrustedBaseline? Baseline { get; init; }
    public string BaselineStatus { get; init; } = "";
    public List<string> ConfigWarnings { get; init; } = [];
    public TimeSpan? Duration { get; init; }
    public bool Simulation { get; init; }
    public string ToolVersion { get; init; } = "0.0.0";
    public string BuildStatus { get; init; } = "";
    /// <summary>Nama/username yang diketik peserta sebelum scan; sekaligus tanda persetujuan pemeriksaan.</summary>
    public string? Participant { get; init; }
}

public enum Conclusion { IndicationsToReview, NoIndicatorsInScope, Incomplete }

public sealed record SessionResult(Conclusion Conclusion, string StopReason, string? ReportPath, bool ReportComplete);

/// <summary>Orkestrasi sesi: menyalakan collector sesuai mode, mengukur resource, dan menutup sesi secara tertib.</summary>
public sealed class CheckerSession : IDisposable
{
    private readonly SessionOptions _opt;
    private readonly CheckerConfig _cfg;
    private readonly PlatformServices _platform;
    private readonly ReportWriter _writer;
    private readonly Action<string> _console;
    private readonly ReportFormatter _formatter;
    private readonly EventBus _bus;
    private readonly RuleEngine _rules;
    private readonly ProcessRegistry _registry = new();
    private readonly RobloxMatcher _matcher;
    private readonly FileIdentityCache _cache;
    private readonly HashWorker _hash;
    private readonly FileMonitor _files;
    private readonly ProcessTracker _tracker;
    private readonly Processor _processor;
    private readonly SummaryCollector _summary = new();
    private readonly ResourceMonitor _resources;
    private readonly Dictionary<string, FeatureState> _features = new(StringComparer.Ordinal);
    private readonly Lock _featureLock = new();
    private readonly CancellationTokenSource _stopCts = new();
    private readonly Correlator? _correlator;
    private readonly ExecutorScriptCollector? _scripts;
    private readonly ExecutorSignalScanner? _executorSignals;
    private RobloxLogScanner? _robloxLogs;
    private readonly EnvironmentScanner? _environment;
    private readonly ThreadStartScanner? _threads;
    private readonly NetworkScanner? _network;
    private int _stalls;
    private TimeSpan _longestStall;
    private TimeSpan _robloxWatched;
    private DateTimeOffset? _robloxFirstSeen;
    private DateTimeOffset? _robloxLastSeen;
    private bool _robloxStartedBeforeChecker;
    private int _pipeAttributions;
    private long _cycles;
    private long _lastCycleTicks;
    private string? _stopReason;
    private volatile bool _optionalDisabled;
    private volatile bool _advancedRunning;
    private DateTimeOffset _start;
    private SourceContext? _context;
    private bool _processorStuck;

    public CheckerSession(SessionOptions options, PlatformServices platform, ReportWriter writer, Action<string> console)
    {
        _opt = options;
        _cfg = options.Config;
        _platform = platform;
        _writer = writer;
        _console = console;
        _formatter = new ReportFormatter(_cfg.MaxFieldLength, new PathRedactor(_cfg.RedactUserProfile));
        _bus = new EventBus(_cfg.EventQueueCapacity);
        _rules = new RuleEngine(options.Indicators);
        _matcher = new RobloxMatcher(_cfg.RobloxProcessNames);
        _cache = new FileIdentityCache(_cfg.HashCacheMaxEntries, TimeSpan.FromMinutes(_cfg.HashCacheTtlMinutes));
        _files = new FileMonitor(_bus, _cfg);
        var integrity = new IntegrityTracker(options.Baseline, () => _files.WatchedVersionDirs);
        _hash = new HashWorker(_cfg.HashQueueCapacity, TimeSpan.FromMilliseconds(_cfg.HashDebounceMs), _cache,
            platform.SignatureVerifier, (job, id) => OnHashResult(job, id, integrity));
        _tracker = new ProcessTracker(platform.ProcessSource, platform.ProcessInspector, _bus, _matcher, _registry, _cfg);
        _correlator = options.Mode >= CheckerMode.Enhanced || options.Simulation
            ? new Correlator(TimeSpan.FromSeconds(_cfg.CorrelationWindowSeconds), TimeSpan.FromSeconds(_cfg.LateEventToleranceSeconds), _cfg.CorrelationMaxEntries)
            : null;
        if (_cfg.ExecutorSignals)
        {
            _scripts = new ExecutorScriptCollector(_bus, _cfg, ScriptVaultFor(writer.Path), () => _tracker.TrackedCount > 0);
            _executorSignals = new ExecutorSignalScanner(platform.ProcessInspector, platform.ConnectionSource, platform.SignatureVerifier,
                _matcher, _bus, _scripts, platform.SelfPid, platform.HandleSource, _cfg.OverlayCheck ? platform.WindowSource : null)
            {
                HandleBurstDuration = TimeSpan.FromSeconds(_cfg.HandleBurstSeconds),
                NewProcessBurstDuration = TimeSpan.FromSeconds(Math.Min(60, _cfg.HandleBurstSeconds)),
            };
        }
        if (_cfg.EnvironmentChecks || _cfg.ExecutionHistory)
            _environment = new EnvironmentScanner(_bus, platform.SignatureVerifier, options.Indicators, _cfg, _scripts, _matcher,
                _cfg.EnvironmentChecks ? platform.DriverSource : null, _cfg.ExecutionHistory ? platform.ExecutionHistorySource : null,
                _cfg.EnvironmentChecks ? platform.PipeSource : null, platform.SelfImage, () => _tracker.TrackedCount > 0);
        if (_cfg.ThreadStartCheck) _threads = new ThreadStartScanner(platform.ProcessInspector, _bus);
        if (_cfg.NetworkChecks)
            _network = new NetworkScanner(_bus, platform.NetworkConfigSource, platform.DriverSource, () => _tracker.TrackedCount > 0,
                platform.ConnectionSource, platform.ProcessInspector);
        _processor = new Processor(_bus, _rules, new Deduplicator(TimeSpan.FromSeconds(_cfg.DedupWindowSeconds), _cfg.DedupMaxEntries),
            _correlator, _writer, _formatter, _hash, _summary, console, TimeSpan.FromSeconds(_cfg.LateEventToleranceSeconds))
        {
            Persistence = platform.PersistenceInspector,
            Executor = _cfg.ExecutorSignals ? new ExecutorCorrelator() : null,
            SimulationMode = options.Simulation,
            PersistenceEnabled = options.Mode >= CheckerMode.Enhanced && platform.PersistenceInspector is not null,
        };
        _processor.WriterFailed += reason => RequestStop($"WRITER_FAILED: penulisan laporan gagal ({reason})");
        _writer.LimitHit += () => RequestStop($"REPORT_LIMIT: batas ukuran laporan {_cfg.ReportMaxMiB} MiB tercapai; pemeriksaan dihentikan");
        _resources = new ResourceMonitor(Math.Max(1, 60 / _cfg.ResourceSampleSeconds), _cfg.CpuSoftLimitPercent,
            _cfg.MemorySoftLimitMiB, _cfg.MemoryHardLimitMiB);
        _hash.IsPaused = () => _resources.Throttled;
    }

    /// <summary>Folder bukti script: &lt;nama laporan tanpa .txt&gt;_scripts di samping laporan.</summary>
    public static string? ScriptVaultFor(string? reportPath) =>
        string.IsNullOrEmpty(reportPath) ? null
            : Path.Combine(Path.GetDirectoryName(reportPath) ?? ".", Path.GetFileNameWithoutExtension(reportPath) + "_scripts");

    /// <summary>Untuk komponen platform yang perlu memetakan event (Sysmon) ke identitas proses.</summary>
    public ProcessRegistry Registry => _registry;
    public EventBus Bus => _bus;
    public RobloxMatcher Matcher => _matcher;

    /// <summary>Heartbeat untuk UI: waktu putaran pemeriksaan terakhir (rekonsiliasi atau tick cepat) dan jumlah putaran.</summary>
    public DateTimeOffset? LastCycle
    {
        get
        {
            var t = Interlocked.Read(ref _lastCycleTicks);
            return t == 0 ? null : new DateTimeOffset(t, TimeSpan.Zero).ToLocalTime();
        }
    }

    public long Cycles => Interlocked.Read(ref _cycles);

    /// <summary>Jeda maksimum antar-putaran sebelum dianggap macet (dipakai UI untuk warna heartbeat).</summary>
    public TimeSpan StallThreshold => TimeSpan.FromSeconds(_cfg.ProcessReconcileSeconds * _cfg.StallFactor);

    private void Beat(DateTimeOffset now)
    {
        Interlocked.Exchange(ref _lastCycleTicks, now.UtcTicks);
        Interlocked.Increment(ref _cycles);
    }

    public void RequestStop(string reason)
    {
        Interlocked.CompareExchange(ref _stopReason, reason, null);
        try { _stopCts.Cancel(); } catch (ObjectDisposedException) { }
    }

    public async Task<SessionResult> RunAsync(CancellationToken userCancel)
    {
        _start = DateTimeOffset.Now;
        if (_cfg.RobloxLogCheck && _platform.RobloxLogDirectories.Count > 0)
            _robloxLogs = new RobloxLogScanner(_bus, _cfg, _platform.RobloxLogDirectories, _start);
        _context = new SourceContext
        {
            Bus = _bus,
            Config = _cfg,
            SessionStart = _start,
            Mapper = new SysmonMapper(_matcher, _opt.Indicators, _registry, new RelevantActors(), _platform.SelfPid, Environment.ProcessPath),
        };
        WriteHeader();

        using var collectorsCts = CancellationTokenSource.CreateLinkedTokenSource(userCancel, _stopCts.Token);
        using var processorCts = new CancellationTokenSource();
        var ct = collectorsCts.Token;

        var processorTask = Task.Run(() => _processor.RunAsync(processorCts.Token), CancellationToken.None);
        var hashTask = Task.Run(() => _hash.RunAsync(ct), CancellationToken.None);

        SetFeature("process_inventory", FeatureState.Active($"rekonsiliasi tiap {_cfg.ProcessReconcileSeconds} dtk"));
        SetFeature("module_metadata", FeatureState.Active($"cek ulang tiap {_cfg.ModuleRecheckSeconds} dtk, hanya proses Roblox"));
        SetFeature("file_identity", _platform.SignatureVerifier.IsAvailable
            ? FeatureState.Active("SHA-256 streaming + Authenticode lokal (tanpa cek revocation online)")
            : FeatureState.Active("SHA-256 streaming; verifikasi tanda tangan unavailable di platform ini"));
        SetFeature("health_monitor", FeatureState.Active($"sampel tiap {_cfg.ResourceSampleSeconds} dtk"));
        SetFeature("trusted_baseline", _opt.Baseline?.IsLoaded == true ? FeatureState.Active(_opt.BaselineStatus) : FeatureState.Unavailable(_opt.BaselineStatus));

        var fileProblems = _files.Start(_platform.InstallDirectories, _platform.VersionRoots);
        SetFeature("file_monitor", _platform.InstallDirectories.Count == 0 && _platform.VersionRoots.Count == 0
            ? FeatureState.Unavailable("instalasi Roblox tidak ditemukan dari bukti lokal; akan dicoba lagi dari path proses Roblox")
            : fileProblems.Count == 0
                ? FeatureState.Active($"{_files.WatchedVersionDirs.Count} folder versi, {_platform.VersionRoots.Count} folder induk")
                : FeatureState.Active("sebagian: " + string.Join("; ", fileProblems)));
        foreach (var dir in _platform.ValidationWatchDirs)
        {
            var problem = _files.AddValidationDir(dir);
            SetFeature("validation_watch", problem is null
                ? FeatureState.Active($"folder uji tester dipantau (bukan instalasi Roblox): {dir}")
                : FeatureState.Unavailable(problem));
        }
        foreach (var dir in _platform.InstallDirectories)
            Publish(Info(EventTypes.RobloxInstallFound, "InstallLocator").With("path", dir).With("how", _platform.InstallDiscoveryNote));

        var correlate = _opt.Mode >= CheckerMode.Enhanced || _opt.Simulation;
        SetFeature("correlation", correlate ? FeatureState.Active($"jendela {_cfg.CorrelationWindowSeconds} dtk") : FeatureState.Off());
        SetFeature("persistence_lookup", _processor.PersistenceEnabled ? FeatureState.Active("hanya untuk file dari temuan REVIEW/HIGH") : FeatureState.Off());
        SetFeature("memory_map", _opt.Mode == CheckerMode.Advanced
            ? FeatureState.Active($"tiap {_cfg.MemoryScanIntervalSeconds} dtk, maks {_cfg.MemoryScanMaxDurationMs} ms/proses")
            : FeatureState.Off("hanya mode Advanced"));
        SetFeature("etw", _opt.Mode == CheckerMode.Advanced
            ? FeatureState.NotImplemented("consumer ETW belum diimplementasikan di versi ini; tidak ada data ETW")
            : FeatureState.Off("hanya mode Advanced; belum diimplementasikan"));
        SetFeature("executor_signals", _executorSignals is null ? FeatureState.Off("ExecutorSignals=false di config")
            : FeatureState.Active($"tiap {_cfg.ProcessReconcileSeconds} dtk: pola folder executor, proses unsigned baru" +
                                  (_platform.ConnectionSource is null ? "; koneksi localhost unavailable di platform ini" : ", koneksi localhost ke Roblox") +
                                  (_platform.HandleSource is null ? "; handle memori ke Roblox unavailable di platform ini" : ", handle memori ke Roblox (tabel handle)")));
        SetFeature("executor_script_capture", _scripts?.VaultDir is { } vault
            ? FeatureState.Active($"isi script dari folder executor yang terdeteksi disalin ke {vault} (maks {_cfg.ExecutorScriptMaxKiB} KiB/file)")
            : FeatureState.Off(_cfg.CaptureExecutorScripts ? "sinyal executor nonaktif" : "CaptureExecutorScripts=false di config"));
        SetFeature("handle_burst", _executorSignals is null || _platform.HandleSource is null ? FeatureState.Off("butuh sinyal executor + tabel handle")
            : _cfg.HandleBurstSeconds == 0 ? FeatureState.Off("HandleBurstSeconds=0 di config")
            : FeatureState.Active($"tabel handle tiap {_cfg.FastTickSeconds} dtk selama {_cfg.HandleBurstSeconds} dtk setelah Roblox mulai / proses baru muncul"));
        SetFeature("overlay_check", _executorSignals is null ? FeatureState.Off("sinyal executor nonaktif")
            : !_cfg.OverlayCheck ? FeatureState.Off("OverlayCheck=false di config")
            : _platform.WindowSource is null ? FeatureState.Unavailable("enumerasi jendela tidak tersedia di platform ini")
            : FeatureState.Active("jendela topmost + layered/transparan di atas Roblox; judul jendela tidak diambil"));
        var env = _cfg.EnvironmentChecks && _environment is not null;
        SetFeature("roblox_dir_inventory", !env ? FeatureState.Off("EnvironmentChecks=false di config")
            : !_platform.SignatureVerifier.IsAvailable ? FeatureState.Unavailable("verifikasi tanda tangan tidak tersedia di platform ini")
            : FeatureState.Active("DLL/EXE di folder versi Roblox yang tidak ditandatangani Roblox/Microsoft"));
        SetFeature("executor_folder_scan", !env ? FeatureState.Off("EnvironmentChecks=false di config")
            : _platform.UserFolderRoots.Count == 0 ? FeatureState.Unavailable("tidak ada folder pengguna untuk dipindai")
            : FeatureState.Active($"nama folder saja, di {string.Join(", ", _platform.UserFolderRoots.Select(r => $"{r.Path} (kedalaman {r.Depth})"))}"));
        SetFeature("driver_check", !env ? FeatureState.Off("EnvironmentChecks=false di config")
            : _platform.DriverSource is null ? FeatureState.Unavailable("enumerasi driver tidak tersedia di platform ini")
            : FeatureState.Active($"driver aktif + Code Integrity + Secure Boot; perubahan dicek tiap {_cfg.ProcessReconcileSeconds} dtk"));
        SetFeature("named_pipes", !env ? FeatureState.Off("EnvironmentChecks=false di config")
            : _platform.PipeSource is null ? FeatureState.Unavailable("daftar named pipe tidak tersedia di platform ini")
            : FeatureState.Active("nama pipe baru selama sesi; pipe tidak dibuka"));
        SetFeature("execution_history", !_cfg.ExecutionHistory ? FeatureState.Off("ExecutionHistory=false di config")
            : _platform.ExecutionHistorySource is null ? FeatureState.Unavailable("jejak eksekusi tidak tersedia di platform ini")
            : FeatureState.Active($"UserAssist/BAM/Compatibility Assistant/Prefetch, {_cfg.HistoricalLookbackHours} jam; hanya exe di folder pengguna yang unsigned/ter-pack/terhapus/berpola executor"));
        SetFeature("roblox_logs", !_cfg.RobloxLogCheck ? FeatureState.Off("RobloxLogCheck=false di config")
            : _robloxLogs is null ? FeatureState.Unavailable("folder log Roblox tidak tersedia di platform ini")
            : FeatureState.Active($"log client Roblox {_cfg.HistoricalLookbackHours} jam + baris baru tiap {_cfg.ProcessReconcileSeconds} dtk; " +
                                  "hanya baris yang menyebut fungsi khusus executor yang dicatat"));
        SetFeature("thread_start", _threads is null ? FeatureState.Off("ThreadStartCheck=false di config")
            : FeatureState.Active($"alamat awal thread proses Roblox tiap {_cfg.ModuleRecheckSeconds} dtk; isi memori tidak dibaca"));
        SetFeature("network_checks", _network is null ? FeatureState.Off("NetworkChecks=false di config")
            : _platform.NetworkConfigSource is null ? FeatureState.Unavailable("konfigurasi jaringan tidak tersedia di platform ini")
            : FeatureState.Active("proxy sistem, root certificate alat penyadap, driver pengatur paket (lag switch), adapter VPN; isi lalu lintas tidak dibaca"));
        SetFeature("pipe_attribution", _executorSignals is null || _environment is null || !_cfg.EnvironmentChecks || _platform.PipeSource is null
            ? FeatureState.Off("butuh sinyal executor + daftar named pipe")
            : FeatureState.Active("pipe baru dikaitkan ke proses unsigned baru berdasarkan waktu; pipe tidak dibuka"));
        SetFeature("stall_watch", FeatureState.Active($"jeda pemeriksaan > {_cfg.ProcessReconcileSeconds * _cfg.StallFactor} dtk dicatat (checker dibekukan/sleep)"));
        foreach (var (name, state) in _platform.ExtraFeatures) SetFeature(name, state);

        var background = new List<Task>
        {
            Task.Run(() => TrackerLoopAsync(ct), CancellationToken.None),
            Task.Run(() => ResourceLoopAsync(ct), CancellationToken.None),
        };
        if (_environment is not null)
            background.Add(Task.Run(() => EnvironmentStartup(ct), CancellationToken.None));

        foreach (var src in _platform.HistoricalSources)
        {
            background.Add(Task.Run(() =>
            {
                var state = SafeStart(src, ct);
                SetFeature("historical:" + src.Name, state);
            }, CancellationToken.None));
        }
        if (_platform.HistoricalSources.Count == 0) SetFeature("historical_logs", FeatureState.Unavailable("tidak ada sumber log historis pada platform ini"));

        if (_opt.Mode >= CheckerMode.Enhanced || _opt.Simulation)
        {
            foreach (var src in _platform.LiveSources) SetFeature("live:" + src.Name, SafeStart(src, ct));
            if (_platform.LiveSources.Count == 0) SetFeature("sysmon_live", FeatureState.Unavailable("tidak ada sumber event live"));
            if (_platform.PersistenceInspector is not null)
                SetFeature("persistence_lookup", _platform.PersistenceInspector.Start(_context, ct));
        }
        else
        {
            SetFeature("sysmon_live", FeatureState.Off("hanya mode Enhanced/Advanced"));
        }

        _console(_opt.Duration is { } d
            ? $"Monitoring berjalan selama {d}. Tekan Ctrl+C untuk berhenti lebih awal."
            : "Monitoring berjalan. Tekan Ctrl+C untuk berhenti.");

        try
        {
            if (_opt.Duration is { } duration) await Task.Delay(duration, ct).ConfigureAwait(false);
            else await Task.Delay(Timeout.Infinite, ct).ConfigureAwait(false);
            RequestStop("DURATION_ELAPSED: durasi sesi yang diminta selesai");
        }
        catch (OperationCanceledException)
        {
            if (userCancel.IsCancellationRequested) RequestStop("USER_STOP: dihentikan pengguna (Ctrl+C/penutupan)");
        }
        PublishCoverage(DateTimeOffset.Now);

        // Penghentian tertib: hentikan collector → habiskan antrean → ringkasan → flush.
        await collectorsCts.CancelAsync().ConfigureAwait(false);
        foreach (var src in _platform.LiveSources.Concat(_platform.HistoricalSources)) SafeDispose(src);
        if (_platform.PersistenceInspector is not null) SafeDispose(_platform.PersistenceInspector);
        _files.Dispose();
        _scripts?.Dispose();
        var waitAll = Task.WhenAll(background.Append(hashTask));
        await Task.WhenAny(waitAll, Task.Delay(_cfg.ShutdownDrainTimeoutMs, CancellationToken.None)).ConfigureAwait(false);
        await processorCts.CancelAsync().ConfigureAwait(false);
        await Task.WhenAny(processorTask, Task.Delay(_cfg.ShutdownDrainTimeoutMs, CancellationToken.None)).ConfigureAwait(false);
        if (processorTask.IsCompleted)
            _processor.Drain(TimeSpan.FromMilliseconds(_cfg.ShutdownDrainTimeoutMs));
        else
            _console("PERINGATAN: processor belum berhenti dalam batas waktu; antrean tersisa tidak dihabiskan (dicatat di ringkasan).");
        _processorStuck = !processorTask.IsCompleted;

        var conclusion = DecideConclusion();
        var summary = BuildSummary(conclusion);
        var complete = true;
        foreach (var line in summary)
            if (!_writer.WriteReservedLine(_formatter.FreeText(line))) complete = false;
        _writer.Flush(toDisk: true);
        if (_writer.Failed || !complete)
        {
            _console("PERINGATAN: ringkasan tidak dapat ditulis lengkap ke laporan. Ringkasan ditampilkan di bawah:");
            foreach (var line in summary) _console(line);
        }
        else
        {
            foreach (var line in summary.SkipWhile(l => !l.StartsWith("KESIMPULAN", StringComparison.Ordinal)).Take(6)) _console(line);
        }
        return new SessionResult(conclusion, _stopReason ?? "", _writer.Path, !_writer.Failed && complete && !_writer.LimitReached);
    }

    private FeatureState SafeStart(IEventSource src, CancellationToken ct)
    {
        try { return src.Start(_context!, ct); }
        catch (Exception e) when (e is not OutOfMemoryException) { return FeatureState.Unavailable($"gagal: {e.Message}"); }
    }

    private static void SafeDispose(IDisposable d)
    {
        try { d.Dispose(); } catch (Exception e) when (e is not OutOfMemoryException) { }
    }

    /// <summary>Pemeriksaan sekali jalan di awal sesi (IO berat, tidak menahan loop proses).</summary>
    private void EnvironmentStartup(CancellationToken ct)
    {
        var env = _environment!;
        var now = DateTimeOffset.Now;
        Guard("code_integrity", () => { if (_cfg.EnvironmentChecks) env.CheckCodeIntegrity(now); });
        Guard("secure_boot", () => { if (_cfg.EnvironmentChecks) env.CheckSecureBoot(now); });
        Guard("hosts_file", () => { if (_cfg.EnvironmentChecks) env.CheckHostsFile(now, _platform.HostsFile); });
        Guard("executor_folder_scan", () => { if (_cfg.EnvironmentChecks) env.ScanUserFolders(now, _platform.UserFolderRoots, ct); });
        Guard("execution_history", () => { if (_cfg.ExecutionHistory) env.ScanExecutionHistory(now, ct); });
    }

    private void Guard(string check, Action action)
    {
        try { action(); }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            Publish(new Observation { EventType = EventTypes.CheckUnavailable, Source = "Environment", EventTime = DateTimeOffset.Now, Category = EventCategory.Coverage }
                .With("check", check).With("exception", e.GetType().Name).With("reason", e.Message));
        }
    }

    /// <summary>SESSION_COVERAGE: berapa lama Roblox benar-benar dipantau, supaya admin tahu scan mencakup match atau tidak.</summary>
    private void PublishCoverage(DateTimeOffset now)
    {
        var session = now - _start;
        var o = Info(EventTypes.SessionCoverage, "Session");
        o.With("session_seconds", ((long)session.TotalSeconds).ToString(CultureInfo.InvariantCulture))
         .With("roblox_watched_seconds", ((long)_robloxWatched.TotalSeconds).ToString(CultureInfo.InvariantCulture))
         .With("roblox_watched_pct", session.TotalSeconds <= 0 ? "0"
             : Math.Min(100, Math.Round(_robloxWatched.TotalSeconds * 100 / session.TotalSeconds)).ToString(CultureInfo.InvariantCulture))
         .With("roblox_first_seen", _robloxFirstSeen is { } f ? Time.Iso(f) : "tidak terlihat")
         .With("roblox_last_seen", _robloxLastSeen is { } l ? Time.Iso(l) : null)
         .With("roblox_started_before_checker", _robloxFirstSeen is null ? null : _robloxStartedBeforeChecker ? "yes" : "no")
         .With("stalls", _stalls.ToString(CultureInfo.InvariantCulture))
         .With("note", "Live monitoring sepanjang match memberi cakupan penuh; scan singkat sebelum match tidak melihat executor yang dibuka sesudahnya");
        Publish(o);
    }

    /// <summary>Di antara rekonsiliasi: hanya snapshot proses + scan handle bila burst aktif.</summary>
    private void FastTick(DateTimeOffset now)
    {
        if (_executorSignals is null || _platform.HandleSource is null || _cfg.HandleBurstSeconds == 0 || _resources.Throttled) return;
        Guard("handle_burst", () => _executorSignals.FastScan(now, _platform.ProcessSource.Snapshot(), _tracker.RobloxProcesses));
    }

    private async Task TrackerLoopAsync(CancellationToken ct)
    {
        var reconcile = TimeSpan.FromSeconds(_cfg.ProcessReconcileSeconds);
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(Math.Min(_cfg.FastTickSeconds, _cfg.ProcessReconcileSeconds)));
        var lastMemoryScan = DateTimeOffset.MinValue;
        var lastThreadScan = DateTimeOffset.MinValue;
        var lastFull = DateTimeOffset.MinValue;
        var stallLimit = TimeSpan.FromSeconds(_cfg.ProcessReconcileSeconds * _cfg.StallFactor);
        var failedWatchDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        do
        {
            var now = DateTimeOffset.Now;
            Beat(now);
            if (now - lastFull < reconcile - TimeSpan.FromMilliseconds(500))
            {
                FastTick(now);
                continue;
            }
            var robloxBefore = _tracker.TrackedCount > 0;
            if (lastFull != DateTimeOffset.MinValue)
            {
                var gap = now - lastFull;
                if (gap > stallLimit) RecordStall(lastFull, now, gap, robloxBefore);
                if (robloxBefore) _robloxWatched += gap > stallLimit ? reconcile : gap;
            }
            lastFull = now;
            _tracker.Reconcile(now, checkModules: true);
            NoteRoblox(now);
            if (_robloxLogs is not null && !_resources.Throttled) Guard("roblox_logs", () => _robloxLogs.Scan(now, ct));
            if (_executorSignals is not null)
            {
                try { _executorSignals.Scan(now, _tracker.LastSnapshot, _tracker.RobloxProcesses); }
                catch (Exception e) when (e is not OutOfMemoryException)
                {
                    Publish(new Observation { EventType = EventTypes.CheckUnavailable, Source = "ExecutorSignals", EventTime = now, Category = EventCategory.Coverage }
                        .With("check", "executor_signals").With("exception", e.GetType().Name).With("reason", e.Message));
                }
            }
            foreach (var dir in _tracker.RunningImageDirectories)
            {
                if (_files.WatchedVersionDirs.Contains(dir, StringComparer.OrdinalIgnoreCase) || !failedWatchDirs.Add(dir)) continue;
                var problem = _files.AddVersionDir(dir);
                if (problem is null)
                {
                    failedWatchDirs.Remove(dir);
                    Publish(Info(EventTypes.RobloxInstallFound, "InstallLocator").With("path", dir).With("how", "path proses Roblox yang berjalan"));
                    SetFeature("file_monitor", FeatureState.Active($"{_files.WatchedVersionDirs.Count} folder versi"));
                }
                else
                {
                    // Dicatat sekali; tidak dicoba ulang tiap rekonsiliasi.
                    var o = Info(EventTypes.CheckUnavailable, "FileWatcher");
                    Publish(new Observation { EventType = o.EventType, Source = o.Source, EventTime = o.EventTime, Category = EventCategory.Coverage }
                        .With("check", "file_monitor_running_dir").With("path", dir).With("api", "FileSystemWatcher").With("reason", problem));
                }
            }

            if (_threads is not null && !_resources.Throttled && _tracker.TrackedCount > 0 &&
                now - lastThreadScan >= TimeSpan.FromSeconds(_cfg.ModuleRecheckSeconds))
            {
                lastThreadScan = now;
                Guard("thread_start", () => _threads.Scan(now, _tracker.RobloxProcesses));
            }
            if (_network is not null) Guard("network_checks", () => _network.Scan(now));

            if (_environment is not null && _cfg.EnvironmentChecks)
            {
                var env = _environment;
                Guard("drivers", () => env.ScanDrivers(now));
                IReadOnlyList<string> freshPipes = [];
                Guard("named_pipes", () => freshPipes = env.ScanPipes(now));
                if (_executorSignals is not null && freshPipes.Count > 0 && _tracker.TrackedCount > 0)
                {
                    var window = TimeSpan.FromSeconds(_cfg.ProcessReconcileSeconds * 2 + 10);
                    foreach (var o in PipeAttributor.Attribute(now, freshPipes, _executorSignals.RecentUnsignedProcesses(now, window)))
                    {
                        _pipeAttributions++;
                        Publish(o);
                    }
                }
                foreach (var dir in _files.WatchedVersionDirs.ToList())
                    _ = Task.Run(() => Guard("roblox_dir_inventory", () => env.InventoryRobloxDir(DateTimeOffset.Now, dir)), CancellationToken.None);
            }

            if (_opt.Mode == CheckerMode.Advanced && !_optionalDisabled && !_resources.Throttled &&
                now - lastMemoryScan >= TimeSpan.FromSeconds(_cfg.MemoryScanIntervalSeconds) && _tracker.TrackedCount > 0)
            {
                lastMemoryScan = now;
                _advancedRunning = true;
                try { _tracker.ScanMemory(now, ct); }
                finally { _advancedRunning = false; }
            }
        } while (await WaitTick(timer, ct).ConfigureAwait(false));
    }

    /// <summary>
    /// Jeda antar-rekonsiliasi jauh melebihi jadwal: thread checker dibekukan (mis. Process Hacker "Suspend"), PC sleep,
    /// atau sistem sangat sibuk. Selama jeda itu tidak ada yang diperiksa, jadi dicatat dan membuat hasil "tidak lengkap".
    /// </summary>
    private void RecordStall(DateTimeOffset from, DateTimeOffset to, TimeSpan gap, bool robloxRunning)
    {
        _stalls++;
        if (gap > _longestStall) _longestStall = gap;
        var o = new Observation { EventType = EventTypes.CheckerStalled, Source = "Session", EventTime = to, Origin = _opt.Simulation ? EventOrigin.Simulation : EventOrigin.Live };
        o.With("gap_seconds", ((long)gap.TotalSeconds).ToString(CultureInfo.InvariantCulture))
         .With("from", Time.Iso(from)).With("to", Time.Iso(to))
         .With("expected_seconds", _cfg.ProcessReconcileSeconds.ToString(CultureInfo.InvariantCulture))
         .With("roblox_running", robloxRunning ? "yes" : "no")
         .With("note", "selama jeda ini tidak ada pemeriksaan. Admin yang menonton share screen melihat jam/heartbeat checker berhenti");
        Publish(o);
    }

    private void NoteRoblox(DateTimeOffset now)
    {
        if (_tracker.TrackedCount == 0) return;
        _robloxLastSeen = now;
        if (_robloxFirstSeen is not null) return;
        _robloxFirstSeen = now;
        _robloxStartedBeforeChecker = _tracker.RobloxProcesses.Values.Any(p => p.Identity.StartTime is { } st && st < _start);
    }

    private async Task ResourceLoopAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(_cfg.ResourceSampleSeconds));
        var lastLog = DateTimeOffset.UtcNow;
        while (await WaitTick(timer, ct).ConfigureAwait(false))
        {
            var uptime = DateTimeOffset.Now - _start;
            var phase = _advancedRunning ? "advanced" : uptime < TimeSpan.FromSeconds(30) || !_hash.IsIdle && uptime < TimeSpan.FromMinutes(2) ? "startup" : "steady";
            var s = _resources.Sample(phase, _bus.Depth, _processor.Processed, _bus.Dropped, _writer.BytesWritten);
            var action = _resources.Evaluate(_bus.Depth, _bus.Capacity);
            switch (action)
            {
                case ShedAction.Throttle:
                    Publish(Info(EventTypes.ResourceThrottle, "ResourceMonitor").With("action", "tunda hashing & pemeriksaan Advanced").With("reason", _resources.LastShedReason));
                    break;
                case ShedAction.Resume:
                    Publish(Info(EventTypes.ResourceThrottle, "ResourceMonitor").With("action", "lanjutkan pekerjaan tambahan").With("reason", _resources.LastShedReason));
                    break;
                case ShedAction.TrimCaches:
                    if (_cache.Count > 0)
                    {
                        _cache.Clear();
                        Publish(Info(EventTypes.ResourceThrottle, "ResourceMonitor").With("action", "kosongkan cache hash").With("reason", _resources.LastShedReason));
                    }
                    break;
                case ShedAction.DisableOptional:
                    _optionalDisabled = true;
                    _processor.PersistenceEnabled = false;
                    _processor.ModuleHashingEnabled = false;
                    SetFeature("memory_map", new FeatureState(FeatureStatusKind.Disabled, "dimatikan karena tekanan memori"));
                    SetFeature("persistence_lookup", new FeatureState(FeatureStatusKind.Disabled, "dimatikan karena tekanan memori"));
                    Publish(Info(EventTypes.FeatureDisabled, "ResourceMonitor").With("features", "memory_map, persistence_lookup, module_hashing").With("reason", _resources.LastShedReason));
                    break;
                case ShedAction.StopSession:
                    RequestStop("MEMORY_PRESSURE: " + _resources.LastShedReason);
                    break;
            }

            if (DateTimeOffset.UtcNow - lastLog >= TimeSpan.FromSeconds(_cfg.ResourceLogSeconds))
            {
                lastLog = DateTimeOffset.UtcNow;
                Publish(Info(EventTypes.ResourceStats, "ResourceMonitor")
                    .With("phase", s.Phase)
                    .With("cpu_avg_60s_pct", _resources.RollingCpuAverage().ToString("F2", CultureInfo.InvariantCulture))
                    .With("private_mib", Mib(s.PrivateBytes)).With("working_set_mib", Mib(s.WorkingSet))
                    .With("queue_depth", s.QueueDepth.ToString(CultureInfo.InvariantCulture))
                    .With("queue_capacity", _bus.Capacity.ToString(CultureInfo.InvariantCulture))
                    .With("hash_pending", _hash.PendingCount.ToString(CultureInfo.InvariantCulture))
                    .With("enrichment_skipped", (_bus.EnrichmentSkipped + _hash.Rejected).ToString(CultureInfo.InvariantCulture))
                    .With("processed", s.Processed.ToString(CultureInfo.InvariantCulture))
                    .With("dropped", s.Dropped.ToString(CultureInfo.InvariantCulture))
                    .With("report_bytes", s.ReportBytes.ToString(CultureInfo.InvariantCulture)));
            }
        }
    }

    private static async Task<bool> WaitTick(PeriodicTimer timer, CancellationToken ct)
    {
        try { return await timer.WaitForNextTickAsync(ct).ConfigureAwait(false); }
        catch (OperationCanceledException) { return false; }
    }

    private void OnHashResult(HashJob job, FileIdentity id, IntegrityTracker integrity)
    {
        var o = new Observation
        {
            EventType = job.EnrichmentType,
            Source = "HashWorker",
            EventTime = DateTimeOffset.Now,
            EnrichesEventId = job.EventId,
            Category = EventCategory.Enrichment,
            Origin = _opt.Simulation ? EventOrigin.Simulation : EventOrigin.Live,
        };
        o.With("path", id.Path).With("status", id.Status.ToString()).With("detail", id.Detail).With("scope", job.Scope);
        if (id.Status == FileReadStatus.Ok)
        {
            o.With("sha256", id.Sha256).With("size", id.Size.ToString(CultureInfo.InvariantCulture))
             .With("file_version", id.FileVersion).With("company", id.Company).With("product", id.Product)
             .With("signature", id.Signature?.Status).With("signer", id.Signature?.Signer);
            integrity.Annotate(job, id, o);
        }
        _bus.TryPublishEnrichment(o);
    }

    private void SetFeature(string name, FeatureState state)
    {
        lock (_featureLock) _features[name] = state;
        Publish(Info(EventTypes.FeatureStatus, "Session").With("feature", name).With("status", state.Text));
    }

    private Observation Info(string type, string source) => new()
    {
        EventType = type,
        Source = source,
        EventTime = DateTimeOffset.Now,
        Category = EventCategory.Session,
        Origin = _opt.Simulation ? EventOrigin.Simulation : EventOrigin.Live,
    };

    private void Publish(Observation o)
    {
        if (_opt.Simulation && o.Origin == EventOrigin.Live) o.Origin = EventOrigin.Simulation;
        _bus.TryPublish(o);
    }

    private void WriteHeader()
    {
        var lines = new List<string>
        {
            "==== Roblox Check Report (Violence District) ====",
        };
        if (_opt.Simulation)
            lines.Add("**** SIMULASI: laporan ini berisi data sintetis untuk pengujian. BUKAN hasil pemeriksaan PC sungguhan. ****");
        lines.AddRange(
        [
            $"Versi checker: {_opt.ToolVersion}",
            $"Status build: {_opt.BuildStatus}",
            $"SHA-256 checker: {SelfIntegrity.Sha256(_platform.SelfImage ?? Environment.ProcessPath) ?? "tidak terbaca"} (cocokkan dengan hash rilis resmi panitia)",
            $"Peserta: {ParticipantText(_opt.Participant)}",
            $"Mulai: {Time.Iso(_start)}",
            $"Mode: {_opt.Mode}",
            $"Administrator: {(_platform.IsElevated ? "ya" : "tidak")}",
            $"OS: {Environment.OSVersion}",
            "",
            "CAKUPAN:",
        ]);
        lines.AddRange(ScopeText(_opt.Mode).Select(s => "  - " + s));
        lines.AddRange(
        [
            "",
            "PRIVASI: semua data tetap lokal. Tidak ada upload, telemetry, atau cek reputasi cloud. Tidak mengambil password, token,",
            "  cookie, clipboard, screenshot, chat, riwayat browser, atau dokumen. Command line proses tidak disimpan. Path profil diredaksi.",
            "  PENGECUALIAN: file script (.lua/.luau/.txt) di folder yang cocok pola executor DISALIN ke folder *_scripts di samping laporan",
            "  (matikan dengan CaptureExecutorScripts=false). Folder lain tidak dibaca isinya; hanya nama folder yang dicek untuk pola executor.",
            "  PENGECUALIAN: jejak eksekusi Windows (UserAssist/BAM/Compatibility Assistant/Prefetch) dibaca, tapi yang dicatat HANYA exe di folder",
            "  pengguna yang unsigned/ter-pack/terhapus/berpola executor (matikan dengan ExecutionHistory=false). URL asal download",
            "  (Mark-of-the-Web) dicatat untuk exe pelaku sinyal, tanpa query string. Judul jendela dan isi layar tidak diambil.",
            "  PENGECUALIAN: log client Roblox dibaca; yang dicatat HANYA baris yang menyebut fungsi khusus executor (dipotong 240 karakter)",
            "  (matikan dengan RobloxLogCheck=false).",
            "  PENGECUALIAN: file hosts dibaca; yang dicatat HANYA entri untuk domain Roblox. Nama yang diisi peserta dicatat di laporan.",
            "  PENGECUALIAN: pengaturan proxy dibaca; alamat proxy HANYA dicatat kalau menunjuk ke PC ini (localhost). Nama root certificate",
            "  alat penyadap dan nama adapter VPN dicatat (matikan dengan NetworkChecks=false).",
            "  Checker tidak menghapus file, menutup aplikasi, mengubah registry, atau mematikan antivirus/anti-cheat.",
            "INTEGRITAS LAPORAN: file .txt lokal ini dapat diedit pemilik PC. Laporan ini BUKAN bukti yang tahan manipulasi.",
            "",
            "SEVERITY: INFO = konteks/observasi netral. REVIEW = perlu ditinjau manusia; ada penjelasan sah yang umum.",
            "  HIGH = memenuhi aturan bukti kuat yang terdokumentasi (lihat docs/RULES.md). HIGH BUKAN berarti 'cheater confirmed'.",
            "  Temuan HISTORICAL maksimal REVIEW. Waktu: Timestamp = waktu kejadian, Received = diterima checker, Written = ditulis.",
            "",
        ]);
        foreach (var w in _opt.ConfigWarnings) lines.Add("CONFIG: " + w);
        lines.Add($"INDIKATOR: {_opt.Indicators.Count} entri dimuat{(_opt.Indicators.Version is { } v ? $" (versi {v})" : "")}.");
        foreach (var w in _opt.IndicatorWarnings) lines.Add("INDIKATOR DITOLAK: " + w);
        lines.Add("BASELINE: " + _opt.BaselineStatus);
        lines.Add("");
        foreach (var line in lines) _writer.WriteReservedLine(_formatter.FreeText(line));
        _writer.WriteReservedLine(ReportFormatter.ColumnHeader);
        _writer.Flush(toDisk: true);
    }

    private static string ParticipantText(string? name) => SelfIntegrity.CleanParticipant(name) is { Length: > 0 } n
        ? $"{n} (diisi peserta sebelum scan sebagai tanda persetujuan pemeriksaan)"
        : "tidak diisi";

    public static IEnumerable<string> ScopeText(CheckerMode mode)
    {
        yield return "Basic: proses Roblox (PID+waktu mulai, parent, path), metadata & SHA-256 & tanda tangan executable/modul yang bisa diakses,";
        yield return "  pemantauan file di folder instalasi Roblox (bukan seluruh drive), log historis Sysmon/Security 4688 jika tersedia, kesehatan checker.";
        if (mode >= CheckerMode.Enhanced)
            yield return "Enhanced: event Sysmon live yang relevan dengan Roblox, korelasi lintas proses, metadata pipe/jaringan (tanpa isi), startup/service/task/driver terkait temuan.";
        if (mode == CheckerMode.Advanced)
            yield return "Advanced: metadata peta memori proses Roblox secara berkala dan terbatas (tanpa dump). ETW belum tersedia di versi ini.";
        yield return "Semua mode: sinyal executor tanpa nama program (koneksi localhost ke Roblox, folder autoexec/workspace, handle memori ke Roblox,";
        yield return "  overlay di atas Roblox termasuk jendela yang disembunyikan dari screenshot/share screen, proses unsigned/ter-pack), file asing";
        yield return "  di folder Roblox, folder executor di folder pengguna, driver, Code Integrity, Secure Boot, entri domain Roblox di file hosts,";
        yield return "  named pipe (termasuk pipe baru yang muncul bersama proses unsigned baru), alamat awal thread di proses Roblox (kode tanpa";
        yield return "  file modul), proxy sistem, root certificate alat penyadap HTTPS, driver pengatur paket (lag switch), adapter VPN, jejak eksekusi Windows";
        yield return "  termasuk Prefetch (untuk executor yang sudah ditutup/dihapus sebelum pemeriksaan), log client Roblox (baris yang menyebut";
        yield return "  fungsi khusus executor),";
        yield return "  dan salinan file script dari folder executor yang terdeteksi. Script yang dikirim langsung ke memori Roblox tanpa file tidak terlihat.";
        yield return "Tidak semua executor, injection, atau proses tersembunyi dapat dideteksi. Checker tidak melewati proteksi proses atau anti-cheat.";
    }

    private Conclusion DecideConclusion()
    {
        if (_summary.HighCount + _summary.ReviewCount + _summary.HistoricalReviewCount > 0) return Conclusion.IndicationsToReview;
        if (IsIncomplete(out _)) return Conclusion.Incomplete;
        return Conclusion.NoIndicatorsInScope;
    }

    private bool IsIncomplete(out List<string> reasons)
    {
        reasons = [];
        if (_summary.GapEvents > 0) reasons.Add($"{_summary.GapEvents} MONITORING_GAP tercatat");
        if (_summary.Unavailable.Count > 0) reasons.Add("pemeriksaan unavailable: " + string.Join(", ", _summary.Unavailable.Keys));
        if (_tracker.TotalSeen == 0) reasons.Add("tidak ada proses Roblox yang terlihat selama sesi");
        if (_writer.LimitReached) reasons.Add("batas ukuran laporan tercapai");
        if (_writer.Failed) reasons.Add("penulisan laporan gagal");
        if (_stalls > 0) reasons.Add($"pemeriksaan sempat berhenti {_stalls}x (terlama {(long)_longestStall.TotalSeconds} dtk)");
        if (_processorStuck) reasons.Add($"processor tidak berhenti tepat waktu; {_bus.Depth} event di antrean tidak diproses");
        if (_stopReason is not null && (_stopReason.StartsWith("MEMORY", StringComparison.Ordinal) || _stopReason.StartsWith("REPORT_LIMIT", StringComparison.Ordinal) || _stopReason.StartsWith("WRITER", StringComparison.Ordinal)))
            reasons.Add("sesi dihentikan lebih awal: " + _stopReason);
        lock (_featureLock)
            foreach (var (name, state) in _features)
                if (state.Kind is FeatureStatusKind.Unavailable or FeatureStatusKind.Disabled) reasons.Add($"{name}: {state.Text}");
        return reasons.Count > 0;
    }

    private List<string> BuildSummary(Conclusion conclusion)
    {
        var end = DateTimeOffset.Now;
        var l = new List<string> { "", "==================== RINGKASAN SESI ====================" };
        if (_opt.Simulation) l.Add("**** SIMULASI: data sintetis, bukan hasil pemeriksaan sungguhan ****");
        l.Add($"Mulai: {Time.Iso(_start)}   Selesai: {Time.Iso(end)}   Durasi: {(end - _start):hh\\:mm\\:ss}");
        l.Add($"Mode: {_opt.Mode}");
        l.Add($"Alasan berhenti: {_stopReason ?? "tidak diketahui"}");
        l.Add("");
        l.Add("FITUR:");
        lock (_featureLock)
            foreach (var (name, state) in _features.OrderBy(kv => kv.Key, StringComparer.Ordinal)) l.Add($"  {name}: {state.Text}");
        l.Add("");
        l.Add("PEMERIKSAAN:");
        l.Add($"  Proses Roblox terlihat: {_tracker.TotalSeen} (masih berjalan saat akhir: {_tracker.TrackedCount})");
        l.Add($"  Enumerasi modul (percobaan): berhasil {_tracker.ModuleChecksOk}, ditolak/gagal {_tracker.ModuleChecksUnavailable}");
        if (_opt.Mode == CheckerMode.Advanced) l.Add($"  Peta memori (percobaan): berhasil {_tracker.MemoryScansOk}, ditolak/gagal {_tracker.MemoryScansUnavailable}");
        if (_executorSignals is not null)
        {
            l.Add($"  Sinyal executor: pola folder {_executorSignals.FolderMatches}, koneksi localhost ke Roblox {_executorSignals.IpcMatches}, " +
                  $"proses unsigned {_executorSignals.UnsignedMatches}, handle memori ke Roblox {_executorSignals.HandleMatches}; " +
                  $"snapshot TCP berhasil {_executorSignals.TcpSnapshotsOk}, gagal {_executorSignals.TcpSnapshotsFailed}; " +
                  $"scan tabel handle berhasil {_executorSignals.HandleScansOk}, gagal {_executorSignals.HandleScansFailed}" +
                  (_executorSignals.HandleMethod is { } m ? $" (metode {m})" : ""));
            l.Add($"  Overlay di atas Roblox: {_executorSignals.OverlayMatches}; scan handle cepat (burst): {_executorSignals.FastHandleScans}");
            l.Add($"  Script executor tercatat: {_scripts?.Captured ?? 0} dari {_scripts?.RootCount ?? 0} folder executor" +
                  (_scripts?.Captured > 0 && _scripts.VaultDir is { } v ? $"; salinan isi: {v}" : ""));
        }
        if (_environment is { } e)
        {
            l.Add($"  Folder Roblox: file asing {e.ForeignBinaries}; folder executor di folder pengguna {e.ExecutorFoldersFound} (folder dipindai {e.FolderDirsScanned})");
            l.Add($"  Driver aktif {e.DriversActive}, ditandai {e.DriversFlagged}, perubahan selama sesi {e.DriverChanges}");
            l.Add($"  Jejak eksekusi: dibaca {e.HistoryEntriesRead}, dilaporkan {e.HistoryEntriesReported}; pipe cocok indikator {e.PipeIndicatorMatches}");
            var pipes = e.NewPipesWhileRoblox;
            if (pipes.Count > 0) l.Add($"  Named pipe baru saat Roblox berjalan (nama saja, maks 30): {string.Join(", ", pipes)}");
        }
        if (_threads is { } th)
            l.Add($"  Alamat awal thread Roblox: scan berhasil {th.ScansOk}, gagal {th.ScansFailed}; thread dicek {th.ThreadsChecked}, " +
                  $"kelompok tanpa file modul {th.UnbackedGroups}, tidak dapat ditentukan {th.Undetermined}");
        if (_network is { } net)
            l.Add($"  Jaringan: proxy {net.ProxyFindings}, root certificate {net.CertFindings}, driver pengatur paket {net.TrafficTools}, adapter VPN {net.VpnAdapters}; " +
                  $"pipe dikaitkan ke proses baru {_pipeAttributions}");
        l.Add($"  Cakupan: Roblox dipantau {(long)_robloxWatched.TotalSeconds} dtk; pemeriksaan berhenti (stall) {_stalls}x" +
              (_stalls > 0 ? $", terlama {(long)_longestStall.TotalSeconds} dtk" : ""));
        if (_robloxLogs is { } logs)
            l.Add($"  Log Roblox: file dibaca {logs.FilesRead}, baris cocok fungsi executor {logs.LinesMatched}, dilaporkan {logs.Reported}");
        l.Add($"  Hash/identitas file selesai: {_hash.Completed}, ditolak antrean: {_hash.Rejected}, cache hit: {_cache.Hits}");
        l.Add($"  Event diterima: {_bus.Accepted}, diproses: {_processor.Processed}, duplikat digabung: {_summary.DuplicatesMerged}");
        foreach (var (check, n) in _summary.Unavailable) l.Add($"  CHECK_UNAVAILABLE {check}: dicatat {n}x (sekali per proses/sumber)");
        l.Add("");
        l.Add("LOG HISTORIS:");
        if (_summary.HistoricalCoverage.Count == 0) l.Add("  Tidak ada cakupan log historis yang tercatat.");
        foreach (var c in _summary.HistoricalCoverage) l.Add("  " + c);
        l.Add("  Tidak adanya log tidak berarti aktivitas tidak pernah terjadi (log bisa nonaktif, terhapus, atau sudah berputar).");
        l.Add("");
        l.Add($"TEMUAN: HIGH {_summary.HighCount}, REVIEW {_summary.ReviewCount}, HISTORICAL (REVIEW) {_summary.HistoricalReviewCount}");
        foreach (var f in _summary.Findings)
            l.Add($"  {f.EventId} [{ReportFormatter.SeverityText(f.Severity)}]{(f.Origin == EventOrigin.Historical ? " HISTORICAL" : "")} {f.EventType}: {f.Interpretation}");
        if (_summary.FindingsOmitted > 0) l.Add($"  ... {_summary.FindingsOmitted} temuan lain ada di badan laporan.");
        l.Add("");
        l.Add("MONITORING GAP:");
        l.Add($"  Kejadian gap: {_summary.GapEvents}; event terlewat/dibuang: {_summary.GapCount}{(_summary.GapCountUnknown ? " + jumlah tidak diketahui (overflow watcher)" : "")}");
        l.Add($"  FileSystemWatcher overflow: {_files.Overflows}; entri korelasi tergeser: {_correlator?.Evicted ?? 0}; baris tidak tertulis: {_summary.LinesNotWritten}");
        l.Add("");
        l.Add("RESOURCE CHECKER (proses checker saja; TIDAK termasuk Sysmon, layanan Event Log, atau biaya sistem lain):");
        foreach (var (phase, s) in _resources.Phases)
            l.Add($"  {phase}: sampel {s.Samples} (tiap {_cfg.ResourceSampleSeconds} dtk), CPU rata-rata {s.CpuAvg:F2}% / puncak {s.CpuMax:F2}% (dari total {Environment.ProcessorCount} logical core), " +
                  $"private rata-rata {Mib((long)s.PrivateAvg)} / puncak {Mib(s.PrivateMax)} MiB, working set rata-rata {Mib((long)s.WorkingSetAvg)} / puncak {Mib(s.WorkingSetMax)} MiB, " +
                  $"antrean rata-rata {s.QueueAvg:F1} / puncak {s.QueueMax}");
        if (!_resources.PrivateBytesSupported) l.Add("  Catatan: private memory tidak tersedia di platform ini; batas memori memakai working set.");
        l.Add($"  Ukuran laporan: {_writer.BytesWritten} byte (batas {_cfg.ReportMaxMiB} MiB)");
        l.Add("  Target desain Basic (CPU ~1–2%, private ~100 MiB) adalah target, bukan jaminan; bandingkan dengan angka terukur di atas.");
        l.Add("");
        var incomplete = IsIncomplete(out var reasons);
        l.Add("KESIMPULAN: " + conclusion switch
        {
            Conclusion.IndicationsToReview => "Indikasi perlu ditinjau",
            Conclusion.Incomplete => "Pemeriksaan tidak lengkap",
            _ => "Tidak ditemukan indikator pada cakupan pemeriksaan",
        });
        if (incomplete) l.Add("  Keterbatasan: " + string.Join("; ", reasons));
        l.Add("  'Tidak ditemukan indikator' bukan berarti PC pasti bersih. Temuan pada proses Roblox tidak otomatis membuktikan cheating");
        l.Add("  di Violence District. HIGH bukan konfirmasi cheat. Laporan .txt lokal dapat diedit dan bukan bukti tahan manipulasi.");
        l.Add("==================== AKHIR LAPORAN ====================");
        return l;
    }

    private static string Mib(long bytes) => (bytes / 1048576.0).ToString("F1", CultureInfo.InvariantCulture);

    public void Dispose()
    {
        _hash.Dispose();
        _files.Dispose();
        _scripts?.Dispose();
        _resources.Dispose();
        _stopCts.Dispose();
    }
}
