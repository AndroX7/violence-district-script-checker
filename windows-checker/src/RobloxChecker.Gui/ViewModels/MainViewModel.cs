using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Security.Principal;
using Avalonia.Threading;
using RobloxChecker.Core.Analysis;
using RobloxChecker.Core.Config;
using RobloxChecker.Core.Files;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Session;
using RobloxChecker.Gui.Services;
using RobloxChecker.Windows;

namespace RobloxChecker.Gui.ViewModels;

/// <summary>Aksi yang butuh jendela (clipboard, dialog simpan, buka Explorer).</summary>
internal interface IUiHost
{
    Task CopyAsync(string text);
    Task<string?> PickSavePathAsync(string suggestedName);
    void Reveal(string path);
}

internal enum Page { Start, Scanning, Result }

/// <summary>Mode scan GUI. Semua memakai sesi Core yang sama (mode Enhanced); yang berbeda hanya durasinya.</summary>
internal enum ScanKind { Quick, Full, Live }

internal sealed class MainViewModel : Observable
{
    /// <summary>Durasi Quick/Full. Bisa diperpendek oleh test. Live tidak punya durasi (berjalan sampai di-stop).</summary>
    internal static TimeSpan QuickDuration { get; set; } = TimeSpan.FromMinutes(1);
    internal static TimeSpan FullDuration { get; set; } = TimeSpan.FromMinutes(3);
    public const CheckerMode DefaultMode = CheckerMode.Enhanced;
    private const int MaxLogLines = 4000;

    private readonly IUiHost? _host;
    private readonly DispatcherTimer _clockTimer;
    private readonly DispatcherTimer _flushTimer;
    private readonly ConcurrentQueue<LogLineViewModel> _pending = new();
    private readonly List<LogLineViewModel> _allLog = [];
    private readonly RobloxMatcher _matcher;
    private ScanRunner? _runner;
    private Page _page = Page.Start;
    private string _clock = "";
    private bool _consent;
    private bool _robloxRunning;
    private string _robloxDetail = "Not running yet";
    private string _robloxAccount = "not detected";
    private string _participant = "";
    private bool _participantEdited;
    private string? _robloxId;
    private DateTimeOffset _scanStart;
    private DateTimeOffset? _scanEnd;
    private double _progress;
    private int _events, _info, _review, _high, _foldersFound, _robloxProcs;
    private bool _installSeen;
    private int _logFilter;
    private bool _autoScroll = true;
    private bool _stopRequested;
    private string _heartbeatText = "";
    private bool _heartbeatStale;
    private bool _isPrivacyOpen;
    private string _statusText = "Ready";
    private string _error = "";
    private ResultViewModel? _result;
    private int _clockTick;
    private ScanKind _kind = ScanKind.Full;
    private ScanKind _runningKind = ScanKind.Full;
    private bool _isStopConfirmOpen;
    private bool _closeAfterStop;
    private string _latestHigh = "";

    public MainViewModel() : this(null) { }

    public MainViewModel(IUiHost? host)
    {
        _host = host;
        Version = "v" + CliBridge.Version;
        PcName = Environment.MachineName;
        IsSimulation = ScanRunner.IsSimulation;
        IsAdmin = DetectAdmin();
        var config = CheckerConfig.Load(EmbeddedConfig.GuiConfigPath(), out _);
        _matcher = new RobloxMatcher(config.RobloxProcessNames);
        PrivacyLines = CheckerSession.ScopeText(DefaultMode).ToList();

        Stages =
        [
            new StageViewModel("System & Roblox install"),
            new StageViewModel("Running programs"),
            new StageViewModel("Executor folders & scripts"),
            new StageViewModel("Drivers & history"),
            new StageViewModel("Live monitoring"),
            new StageViewModel("Correlate & build verdict"),
        ];

        StartCommand = new RelayCommand(Start, () => Consent && HasParticipant && Page == Page.Start);
        StopCommand = new RelayCommand(Stop, () => Page == Page.Scanning && !_stopRequested);
        CopyLogCommand = new RelayCommand(() => _ = CopyAsync(string.Join(Environment.NewLine, _allLog.Select(l => l.Copy))));
        SetLogFilterCommand = new RelayCommand(p => LogFilter = int.Parse(p as string ?? "0", CultureInfo.InvariantCulture));
        TogglePrivacyCommand = new RelayCommand(() => IsPrivacyOpen = !IsPrivacyOpen);
        ScanAgainCommand = new RelayCommand(Reset);
        ConfirmStopCommand = new RelayCommand(ConfirmStop);
        CancelStopCommand = new RelayCommand(CancelStop);
        DismissHighCommand = new RelayCommand(() => LatestHigh = "");

        Modes =
        [
            new ScanModeOption(ScanKind.Quick, "Quick Scan", "~ 1 min", "Fast pre-match check. Limited coverage: late injectors may be missed.", "LIMITED", SelectMode),
            new ScanModeOption(ScanKind.Full, "Full Scan", "~ 3 min", "Recommended before every match. Balanced coverage.", "RECOMMENDED", SelectMode),
            new ScanModeOption(ScanKind.Live, "Live Monitoring", "No limit", "Runs during the whole match. Press Stop when the match ends.", "DURING MATCH", SelectMode),
        ];
        SelectMode(ScanKind.Full);

        _clockTimer = new DispatcherTimer(TimeSpan.FromSeconds(1), DispatcherPriority.Background, (_, _) => Tick());
        _flushTimer = new DispatcherTimer(TimeSpan.FromMilliseconds(250), DispatcherPriority.Background, (_, _) => Flush());
        Tick();
        _ = Task.Run(ProbeAccount);
    }

    // ---------- session strip ----------
    public string Version { get; }
    public string PcName { get; }
    public bool IsAdmin { get; }
    public bool IsNotAdmin => !IsAdmin;
    public bool IsSimulation { get; }
    public string Clock { get => _clock; private set => Set(ref _clock, value); }
    public string RobloxAccount { get => _robloxAccount; private set => Set(ref _robloxAccount, value); }
    public string? RobloxId { get => _robloxId; private set { Set(ref _robloxId, value); Raise(nameof(HasRobloxId)); } }
    public bool HasRobloxId => !string.IsNullOrEmpty(RobloxId);
    public string StatusText { get => _statusText; private set => Set(ref _statusText, value); }

    // ---------- pages ----------
    public Page Page
    {
        get => _page;
        private set
        {
            if (!Set(ref _page, value)) return;
            Raise(nameof(IsStart));
            Raise(nameof(IsScanning));
            Raise(nameof(IsResult));
            Raise(nameof(IsReadyStatus));
            Raise(nameof(IsScanningStatus));
            Raise(nameof(IsFinishedStatus));
            StartCommand.NotifyCanExecuteChanged();
            StopCommand.NotifyCanExecuteChanged();
        }
    }

    public bool IsStart => Page == Page.Start;
    public bool IsScanning => Page == Page.Scanning;
    public bool IsResult => Page == Page.Result;
    public bool IsReadyStatus => Page == Page.Start;
    public bool IsScanningStatus => Page == Page.Scanning;
    public bool IsFinishedStatus => Page == Page.Result;
    public Task? ScanTask { get; private set; }

    // ---------- start ----------
    /// <summary>Nama/username yang diketik peserta; dicatat di laporan sebagai tanda persetujuan. Tetap terisi untuk scan ulang.</summary>
    public string Participant
    {
        get => _participant;
        set
        {
            _participantEdited = true;
            if (Set(ref _participant, value ?? "")) StartCommand.NotifyCanExecuteChanged();
        }
    }

    /// <summary>Isi kotak nama dari username hasil probe, tapi jangan pernah menimpa yang sudah diketik peserta.</summary>
    private void PrefillParticipant(string name)
    {
        if (_participantEdited || SelfIntegrity.CleanParticipant(_participant).Length > 0) return;
        if (Set(ref _participant, name, nameof(Participant))) StartCommand.NotifyCanExecuteChanged();
    }

    public bool HasParticipant => SelfIntegrity.CleanParticipant(_participant).Length > 0;

    public bool Consent
    {
        get => _consent;
        set { if (Set(ref _consent, value)) StartCommand.NotifyCanExecuteChanged(); }
    }

    public bool RobloxRunning { get => _robloxRunning; private set { Set(ref _robloxRunning, value); Raise(nameof(RobloxNotRunning)); } }
    public bool RobloxNotRunning => !RobloxRunning;
    public string RobloxDetail { get => _robloxDetail; private set => Set(ref _robloxDetail, value); }
    public IReadOnlyList<ScanModeOption> Modes { get; }
    public ScanKind Kind => _kind;
    public string LeadText => _kind switch
    {
        ScanKind.Quick => "Keep this window on your screen share. Takes about 1 minute; play Roblox as normal.",
        ScanKind.Live => "Keep this window on your screen share for the whole match. Runs until you press Stop.",
        _ => "Keep this window on your screen share. Takes about 3 minutes; play Roblox as normal.",
    };

    /// <summary>Durasi sesi untuk mode terpilih; null = Live (sampai di-stop).</summary>
    internal static TimeSpan? DurationFor(ScanKind kind) => kind switch
    {
        ScanKind.Quick => QuickDuration,
        ScanKind.Full => FullDuration,
        _ => null,
    };

    private TimeSpan? RunningDuration => DurationFor(_runningKind);
    public string AdminDetail => IsAdmin ? "Full scan available" : "Limited: restart as Administrator";
    public IReadOnlyList<string> PrivacyLines { get; }
    public bool IsPrivacyOpen { get => _isPrivacyOpen; set => Set(ref _isPrivacyOpen, value); }
    public string Error { get => _error; private set { Set(ref _error, value); Raise(nameof(HasError)); } }
    public bool HasError => !string.IsNullOrEmpty(Error);

    // ---------- scanning ----------
    public ObservableCollection<StageViewModel> Stages { get; }
    public ObservableCollection<LogLineViewModel> Log { get; } = [];
    public double Progress { get => _progress; private set { Set(ref _progress, value); Raise(nameof(ProgressText)); Raise(nameof(ProgressSweep)); Raise(nameof(CenterMain)); } }
    public string ProgressText => ((int)Math.Round(Progress)).ToString(CultureInfo.InvariantCulture);
    public double ProgressSweep => IsLiveScan && !_stopRequested ? 90 : Math.Max(0.5, Progress * 3.6);
    public bool IsLiveScan => _runningKind == ScanKind.Live;
    public bool IsTimedScan => !IsLiveScan;
    public bool RingSpinning => IsLiveScan && !_stopRequested;
    public bool RingStatic => !RingSpinning;
    /// <summary>Angka di tengah ring: persen (Quick/Full) atau waktu berjalan (Live).</summary>
    public string CenterMain => IsLiveScan ? Format(Elapsed) : ProgressText;
    public string CenterSuffix => IsLiveScan ? "" : "%";
    public string ScanKindText => _runningKind switch { ScanKind.Quick => "QUICK SCAN", ScanKind.Live => "LIVE MONITORING", _ => "FULL SCAN" };

    public string PhaseTitle
    {
        get
        {
            if (_stopRequested || RunningDuration is { } d && Elapsed >= d) return "Building your result…";
            if (Elapsed < TimeSpan.FromSeconds(20)) return "Scanning your PC…";
            return IsLiveScan ? "Live monitoring Roblox…" : "Watching Roblox activity…";
        }
    }

    public string RemainingText
    {
        get
        {
            if (_stopRequested) return "Almost done · finishing the report";
            if (RunningDuration is not { } d) return "Running until you press Stop · keep playing normally";
            var left = d - Elapsed;
            if (left <= TimeSpan.Zero) return "Almost done · finishing the report";
            return $"About {Format(left)} left · keep playing normally";
        }
    }

    // ---------- heartbeat engine scan ----------
    /// <summary>
    /// Bukti untuk admin bahwa pemeriksaannya sendiri hidup, bukan hanya jendelanya: jam UI tetap jalan walau thread scan
    /// dibekukan, jadi yang ditampilkan adalah waktu putaran pemeriksaan terakhir dari CheckerSession.
    /// </summary>
    public string HeartbeatText { get => _heartbeatText; private set => Set(ref _heartbeatText, value); }
    public bool HeartbeatStale { get => _heartbeatStale; private set => Set(ref _heartbeatStale, value); }

    private void UpdateHeartbeat(DateTimeOffset now)
    {
        if (_runner?.Heartbeat is not { } hb || _stopRequested)
        {
            HeartbeatText = _stopRequested ? "" : "Checker engine starting…";
            HeartbeatStale = false;
            return;
        }
        if (hb.Last is not { } last)
        {
            HeartbeatText = "Checker engine starting…";
            HeartbeatStale = false;
            return;
        }
        var ago = now - last;
        var seconds = Math.Max(0, (int)ago.TotalSeconds);
        var checks = hb.Cycles.ToString("N0", CultureInfo.InvariantCulture);
        HeartbeatStale = ago > hb.StallThreshold;
        HeartbeatText = HeartbeatStale
            ? $"● CHECKER NOT RESPONDING · last check {seconds}s ago · {checks} checks"
            : $"● Checker alive · last check {seconds}s ago · {checks} checks";
    }

    // ---------- live HIGH banner ----------
    public string LatestHigh { get => _latestHigh; private set { Set(ref _latestHigh, value); Raise(nameof(HasLatestHigh)); } }
    public bool HasLatestHigh => !string.IsNullOrEmpty(LatestHigh);

    // ---------- stop confirmation ----------
    public bool IsStopConfirmOpen { get => _isStopConfirmOpen; private set => Set(ref _isStopConfirmOpen, value); }
    public string StopConfirmTitle => _closeAfterStop ? "Close and stop the scan?" : IsLiveScan ? "Stop live monitoring?" : "Stop the scan early?";
    public string StopConfirmBody => IsLiveScan
        ? "Monitoring ends now and your result is built from everything recorded so far. Only stop when the match is over or the admin asks you to."
        : "The scan ends before the planned time, so some checks may not finish. The admin will see that it was stopped early.";
    public string StopConfirmAction => _closeAfterStop ? "Stop & close" : "Stop & build result";

    public string StartedText => _scanStart == default ? "" : "started " + _scanStart.ToString("HH:mm:ss", CultureInfo.InvariantCulture);
    public string Events => _events.ToString("N0", CultureInfo.InvariantCulture);
    public string InfoCount => _info.ToString("N0", CultureInfo.InvariantCulture);
    public string ReviewCount => _review.ToString("N0", CultureInfo.InvariantCulture);
    public string HighCount => _high.ToString("N0", CultureInfo.InvariantCulture);

    public int LogFilter
    {
        get => _logFilter;
        set
        {
            if (!Set(ref _logFilter, value)) return;
            Raise(nameof(IsFilterAll));
            Raise(nameof(IsFilterReview));
            Raise(nameof(IsFilterHigh));
            RebuildLog();
        }
    }

    public bool IsFilterAll => LogFilter == 0;
    public bool IsFilterReview => LogFilter == 1;
    public bool IsFilterHigh => LogFilter == 2;
    public bool AutoScroll { get => _autoScroll; set => Set(ref _autoScroll, value); }
    public string LastLogLine => _allLog.Count == 0 ? "" : _allLog[^1].Copy;
    public string LogCountText => $"{_allLog.Count.ToString("N0", CultureInfo.InvariantCulture)} lines";

    // ---------- result ----------
    public ResultViewModel? Result { get => _result; private set => Set(ref _result, value); }
    public string FinishedText => _scanEnd is { } end
        ? $"Scan finished {end.ToString("HH:mm:ss", CultureInfo.InvariantCulture)} · {Format(end - _scanStart)}"
        : "";

    // ---------- commands ----------
    public RelayCommand StartCommand { get; }
    public RelayCommand StopCommand { get; }
    public RelayCommand CopyLogCommand { get; }
    public RelayCommand SetLogFilterCommand { get; }
    public RelayCommand TogglePrivacyCommand { get; }
    public RelayCommand ScanAgainCommand { get; }
    public RelayCommand ConfirmStopCommand { get; }
    public RelayCommand CancelStopCommand { get; }
    public RelayCommand DismissHighCommand { get; }

    /// <summary>Jendela harus ditutup setelah scan selesai (pengguna memilih "Stop &amp; close").</summary>
    public event Action? CloseRequested;

    /// <summary>Dipanggil view setiap baris baru ditambahkan (untuk auto-scroll).</summary>
    public event Action? LogAppended;

    private TimeSpan Elapsed => _scanStart == default ? TimeSpan.Zero : (_scanEnd ?? DateTimeOffset.Now) - _scanStart;

    public void Activate()
    {
        _clockTimer.Start();
        RefreshRoblox();
    }

    private void SelectMode(ScanKind kind)
    {
        _kind = kind;
        foreach (var m in Modes) m.IsSelected = m.Kind == kind;
        Raise(nameof(Kind));
        Raise(nameof(LeadText));
    }

    private void Start()
    {
        if (Page != Page.Start) return;
        _runningKind = _kind;
        ResetScanState();
        _scanStart = DateTimeOffset.Now;
        Page = Page.Scanning;
        StatusText = "SCANNING";
        Raise(nameof(StartedText));
        Stages[0].State = StageState.Running;
        Stages[1].State = StageState.Running;
        _flushTimer.Start();

        RaiseScanKind();
        var runner = new ScanRunner(new ScanSettings(DefaultMode, RunningDuration, SelfIntegrity.CleanParticipant(_participant)));
        runner.Log += l => _pending.Enqueue(new LogLineViewModel(l.Time, l.Level, l.Text, Severity.Info));
        runner.Event += OnEvent;
        _runner = runner;
        ScanTask = RunAsync(runner);
    }

    private async Task RunAsync(ScanRunner runner)
    {
        ScanResult? result = null;
        try
        {
            result = await runner.RunAsync().ConfigureAwait(true);
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            _pending.Enqueue(new LogLineViewModel(DateTimeOffset.Now, "ERROR", e.Message, Severity.High));
            Error = "The scan could not run: " + e.Message;
        }
        Flush();
        _flushTimer.Stop();
        _scanEnd = DateTimeOffset.Now;
        foreach (var s in Stages) s.State = StageState.Done;
        Progress = 100;
        _runner = null;
        IsStopConfirmOpen = false;
        if (_closeAfterStop)
        {
            CloseRequested?.Invoke();
            return;
        }
        if (result is null)
        {
            Page = Page.Start;
            StatusText = "Ready";
            return;
        }
        ShowResult(result);
    }

    internal void ShowResult(ScanResult result)
    {
        _scanEnd ??= DateTimeOffset.Now;
        if (_scanStart == default) _scanStart = _scanEnd.Value - (RunningDuration ?? FullDuration);
        Result = new ResultViewModel(result, this, _host, _runningKind);
        StatusText = "FINISHED";
        Raise(nameof(FinishedText));
        Page = Page.Result;
    }

    /// <summary>Isi console tanpa scan (pratinjau/test).</summary>
    internal void AppendLog(IEnumerable<LogLineViewModel> lines)
    {
        foreach (var l in lines) _pending.Enqueue(l);
        Flush();
    }

    /// <summary>Tombol Stop: selalu lewat konfirmasi.</summary>
    public void Stop()
    {
        if (_runner is null || _stopRequested) return;
        RaiseConfirmTexts();
        IsStopConfirmOpen = true;
    }

    /// <summary>
    /// Dipanggil jendela saat akan ditutup. Return true kalau boleh langsung tutup; kalau scan berjalan, konfirmasi
    /// dibuka dan jendela ditutup setelah sesi selesai tertib (ringkasan laporan tetap tertulis).
    /// </summary>
    public bool RequestClose()
    {
        if (!IsScanning || _runner is null) return true;
        if (_stopRequested)
        {
            _closeAfterStop = true;
            return false;
        }
        _closeAfterStop = true;
        RaiseConfirmTexts();
        IsStopConfirmOpen = true;
        return false;
    }

    private void ConfirmStop()
    {
        IsStopConfirmOpen = false;
        StopNow();
    }

    private void CancelStop()
    {
        IsStopConfirmOpen = false;
        _closeAfterStop = false;
        RaiseConfirmTexts();
    }

    /// <summary>Menghentikan sesi tanpa konfirmasi (setelah dikonfirmasi, atau dari test).</summary>
    internal void StopNow()
    {
        if (_runner is null || _stopRequested) return;
        _stopRequested = true;
        _runner.Stop();
        StopCommand.NotifyCanExecuteChanged();
        Raise(nameof(PhaseTitle));
        Raise(nameof(RemainingText));
        Raise(nameof(RingSpinning));
        Raise(nameof(RingStatic));
        Raise(nameof(ProgressSweep));
    }

    private void RaiseConfirmTexts()
    {
        Raise(nameof(StopConfirmTitle));
        Raise(nameof(StopConfirmBody));
        Raise(nameof(StopConfirmAction));
    }

    private void RaiseScanKind()
    {
        Raise(nameof(IsLiveScan));
        Raise(nameof(IsTimedScan));
        Raise(nameof(RingSpinning));
        Raise(nameof(RingStatic));
        Raise(nameof(ScanKindText));
        Raise(nameof(CenterSuffix));
        Raise(nameof(ProgressSweep));
        RaiseConfirmTexts();
    }

    private void Reset()
    {
        Result = null;
        Error = "";
        Consent = false;
        Page = Page.Start;
        StatusText = "Ready";
        RefreshRoblox();
    }

    private void ResetScanState()
    {
        _events = _info = _review = _high = _foldersFound = _robloxProcs = 0;
        _installSeen = false;
        _stopRequested = false;
        _closeAfterStop = false;
        IsStopConfirmOpen = false;
        LatestHigh = "";
        _scanEnd = null;
        _allLog.Clear();
        Log.Clear();
        while (_pending.TryDequeue(out _)) { }
        Progress = 0;
        foreach (var s in Stages)
        {
            s.State = StageState.Waiting;
            s.Meta = "";
            s.MetaWarn = false;
        }
        RaiseCounts();
    }

    /// <summary>Thread latar (tailer laporan).</summary>
    private void OnEvent(ReportEvent e)
    {
        if (!e.IsEnrichment)
        {
            Interlocked.Increment(ref _events);
            if (e.IsFinding)
            {
                if (e.Severity == Severity.High && e.Origin != EventOrigin.Historical) Interlocked.Increment(ref _high);
                else Interlocked.Increment(ref _review);
            }
            else if (e.Severity == Severity.Info) Interlocked.Increment(ref _info);
            switch (e.EventType)
            {
                case EventTypes.RobloxInstallFound: _installSeen = true; break;
                case EventTypes.ProcessSeen: Interlocked.Increment(ref _robloxProcs); break;
                case EventTypes.ExecutorFolderFound or EventTypes.ExecutorFolderPattern: Interlocked.Increment(ref _foldersFound); break;
            }
        }
        _pending.Enqueue(LogLineViewModel.From(e));
    }

    private void Flush()
    {
        var added = false;
        while (_pending.TryDequeue(out var line))
        {
            _allLog.Add(line);
            if (Matches(line)) Log.Add(line);
            if (line.IsHigh && Page == Page.Scanning) LatestHigh = line.Text;
            added = true;
        }
        if (_allLog.Count > MaxLogLines)
        {
            var drop = _allLog.Count - MaxLogLines;
            _allLog.RemoveRange(0, drop);
            RebuildLog();
        }
        else if (Log.Count > MaxLogLines)
        {
            while (Log.Count > MaxLogLines) Log.RemoveAt(0);
        }
        if (added)
        {
            Raise(nameof(LastLogLine));
            Raise(nameof(LogCountText));
            LogAppended?.Invoke();
        }
        if (Page == Page.Scanning) UpdateStages();
        RaiseCounts();
    }

    private bool Matches(LogLineViewModel l) => LogFilter switch
    {
        1 => l.IsReview || l.IsHigh || l.Level == "ERROR",
        2 => l.IsHigh || l.Level == "ERROR",
        _ => true,
    };

    private void RebuildLog()
    {
        Log.Clear();
        foreach (var l in _allLog.Where(Matches)) Log.Add(l);
        LogAppended?.Invoke();
    }

    private void RaiseCounts()
    {
        Raise(nameof(Events));
        Raise(nameof(InfoCount));
        Raise(nameof(ReviewCount));
        Raise(nameof(HighCount));
    }

    /// <summary>Tahap scan untuk tampilan. Perkiraan berdasarkan waktu dan event yang sudah terlihat; tidak memengaruhi pemeriksaan.</summary>
    private void UpdateStages()
    {
        var t = Elapsed;
        void Done(int i, string meta, bool warn = false)
        {
            if (Stages[i].State == StageState.Done) return;
            Stages[i].State = StageState.Done;
            Stages[i].Meta = meta;
            Stages[i].MetaWarn = warn;
        }

        if (_installSeen || t > TimeSpan.FromSeconds(5)) Done(0, Format(t));
        if (Stages[0].IsDone && (_robloxProcs > 0 || t > TimeSpan.FromSeconds(12)))
            Done(1, _robloxProcs > 0 ? $"{_robloxProcs} Roblox proc" : "Roblox not seen", _robloxProcs == 0);
        if (Stages[1].IsDone)
        {
            if (Stages[2].IsWaiting) Stages[2].State = StageState.Running;
            if (t > TimeSpan.FromSeconds(15)) Done(2, _foldersFound > 0 ? $"{_foldersFound} found" : "none", _foldersFound > 0);
        }
        if (Stages[2].IsDone)
        {
            if (Stages[3].IsWaiting) Stages[3].State = StageState.Running;
            if (t > TimeSpan.FromSeconds(20)) Done(3, Format(t));
        }
        var duration = RunningDuration;
        if (Stages[3].IsDone && Stages[4].State != StageState.Done)
        {
            Stages[4].State = StageState.Running;
            Stages[4].Meta = duration is { } d ? $"{Format(t)} / {Format(d)}" : $"{Format(t)} elapsed";
            if (duration is { } limit && t >= limit || _stopRequested)
            {
                Done(4, Format(t));
                Stages[5].State = StageState.Running;
            }
        }
        if (_stopRequested && Stages[5].IsWaiting)
        {
            foreach (var s in Stages.Take(5)) s.State = StageState.Done;
            Stages[5].State = StageState.Running;
        }
        var fraction = duration is { } total ? Math.Clamp(t.TotalSeconds / total.TotalSeconds, 0, 1) : 0;
        Progress = _stopRequested ? Math.Max(Progress, 96) : Math.Round(fraction * 95, 1);
        Raise(nameof(CenterMain));
        Raise(nameof(PhaseTitle));
        Raise(nameof(RemainingText));
    }

    private void Tick()
    {
        var now = DateTimeOffset.Now;
        Clock = now.ToString("dd MMM yyyy · HH:mm:ss", CultureInfo.InvariantCulture) + " · UTC" + now.ToString("zzz", CultureInfo.InvariantCulture);
        if (Page == Page.Start && ++_clockTick % 3 == 0) RefreshRoblox();
        if (Page == Page.Scanning)
        {
            UpdateStages();
            UpdateHeartbeat(now);
        }
    }

    private void RefreshRoblox()
    {
        if (IsSimulation)
        {
            RobloxRunning = true;
            RobloxDetail = "Simulation · PID 4242";
            return;
        }
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            var procs = new WinProcessSource().Snapshot().Where(p => _matcher.IsRobloxName(p.ExeName)).ToList();
            RobloxRunning = procs.Count > 0;
            RobloxDetail = procs.Count > 0 ? $"PID {procs[0].Pid.ToString(CultureInfo.InvariantCulture)}" : "Open Roblox before scanning";
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            RobloxDetail = "Could not check";
        }
    }

    private void ProbeAccount()
    {
        var (id, name) = RobloxAccountProbe.Find();
        Dispatcher.UIThread.Post(() =>
        {
            RobloxAccount = name is not null ? "@" + name : id is not null ? "detected" : "not detected";
            RobloxId = id;
            if (name is not null) PrefillParticipant(name);
        });
    }

    private static bool DetectAdmin()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch (Exception e) when (e is not OutOfMemoryException) { return false; }
    }

    internal Task CopyAsync(string text) => _host?.CopyAsync(text) ?? Task.CompletedTask;

    internal static string Format(TimeSpan t) =>
        t.TotalHours >= 1 ? t.ToString(@"h\:mm\:ss", CultureInfo.InvariantCulture) : $"{(int)t.TotalMinutes}:{t.Seconds:00}";
}
