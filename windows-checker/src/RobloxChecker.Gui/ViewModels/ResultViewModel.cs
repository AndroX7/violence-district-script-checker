using System.Collections.ObjectModel;
using System.Globalization;
using RobloxChecker.Core.Files;
using RobloxChecker.Gui.Services;

namespace RobloxChecker.Gui.ViewModels;

internal sealed class ResultViewModel : Observable
{
    private readonly ScanResult _r;
    private readonly MainViewModel _main;
    private readonly IUiHost? _host;
    private bool _consoleExpanded;
    private bool _highOnly;
    private string _toast = "";

    public ResultViewModel(ScanResult r, MainViewModel main, IUiHost? host, ScanKind kind = ScanKind.Full)
    {
        _r = r;
        Kind = kind;
        _main = main;
        _host = host;
        Participant = main.HasParticipant ? SelfIntegrity.CleanParticipant(main.Participant) : "-";
        Executors = r.Executors.Select(e => new ExecutorViewModel(e, Copy)).ToList();
        AllFindings = r.Findings.Select(f => new FindingViewModel(f)).ToList();
        if (AllFindings.Count > 0) AllFindings[0].IsExpanded = true;
        Findings = new ObservableCollection<FindingViewModel>(AllFindings);
        Checks = r.Checks.Select(c => new CheckTileViewModel(c)).ToList();
        _consoleExpanded = !ShowEvidence;

        ToggleConsoleCommand = new RelayCommand(() => ConsoleExpanded = !ConsoleExpanded);
        SetFindingFilterCommand = new RelayCommand(p => HighOnly = p as string == "high");
        CopyReportIdCommand = new RelayCommand(() => Copy(ReportId));
        OpenFolderCommand = new RelayCommand(() => { if (r.ReportPath is not null) _host?.Reveal(r.ReportPath); }, () => r.ReportPath is not null);
        SaveReportCommand = new RelayCommand(() => _ = SaveAsync(), () => r.ReportPath is not null);
    }

    public ScanKind Kind { get; }
    public bool IsQuickScan => Kind == ScanKind.Quick;
    public string ScanKindText => Kind switch { ScanKind.Quick => "Quick", ScanKind.Live => "Live", _ => "Full" };
    public bool StoppedEarly => Kind != ScanKind.Live && _r.StopReason.StartsWith("USER_STOP", StringComparison.Ordinal);
    public Verdict Verdict => _r.Verdict;
    public bool IsClean => Verdict == Verdict.Clean;
    public bool IsSuspect => Verdict == Verdict.Suspect;
    public bool IsNeedsReview => Verdict == Verdict.NeedsReview;
    public bool IsIncomplete => Verdict == Verdict.Incomplete;
    public string Headline => _r.Headline;
    public string Description => _r.Description;
    public string High => _r.High.ToString("N0", CultureInfo.InvariantCulture);
    public string Review => _r.Review.ToString("N0", CultureInfo.InvariantCulture);
    public string Info => _r.Info.ToString("N0", CultureInfo.InvariantCulture);
    public bool HighIsZero => _r.High == 0;
    public bool ReviewIsZero => _r.Review == 0;
    public string Mode => $"{ScanKindText} · {_r.Mode}";
    public string ReportId => _r.ReportId;
    public string RobloxSignature => _r.RobloxSignature;
    public bool Simulation => _r.Simulation;
    public string ReportFolder => _r.ReportPath is null ? "-"
        : _r.ReportPath.LastIndexOfAny(['\\', '/']) is var i and > 0 ? _r.ReportPath[..i] : "-";
    public bool ReportIncomplete => !_r.ReportComplete;
    public string Participant { get; }
    /// <summary>SHA-256 exe checker; versi pendek di layar, lengkap di tooltip dan laporan.</summary>
    public string CheckerHash { get; } = SelfIntegrity.Sha256(Environment.ProcessPath) ?? "unreadable";
    public string CheckerHashShort => CheckerHash.Length == 64 ? $"{CheckerHash[..8]}…{CheckerHash[^8..]}" : CheckerHash;
    public string StopReason => _r.StopReason;

    public IReadOnlyList<ExecutorViewModel> Executors { get; }
    public bool HasExecutors => Executors.Count > 0;
    public ExecutorViewModel? Primary => Executors.Count > 0 ? Executors[0] : null;
    public IReadOnlyList<TrailStepViewModel> PrimaryTrail => Primary?.Trail ?? [];
    public bool HasTrail => PrimaryTrail.Count > 0;
    public string PrimaryName => Primary?.Name ?? "";
    public string ExecutorCountText => $"{Executors.Count} found";
    public IReadOnlyList<FindingViewModel> AllFindings { get; }
    public ObservableCollection<FindingViewModel> Findings { get; }
    public bool HasFindings => AllFindings.Count > 0;
    public string FindingsAllText => $"High & Review · {AllFindings.Count}";
    public string FindingsHighText => $"High · {AllFindings.Count(f => f.IsHigh)}";
    public IReadOnlyList<CheckTileViewModel> Checks { get; }
    public string ChecksSummary => $"{Checks.Count(c => !c.IsNotAvailable)} of {Checks.Count} completed";

    // Varian tata letak (lihat desain asset/ui-03..05).
    public bool ShowExecutorPanel => HasExecutors;
    public bool ShowNoExecutorPanel => !HasExecutors && IsNeedsReview;
    public bool ShowExplainPanel => !HasExecutors && IsNeedsReview;
    public bool ShowChecksPanel => !HasExecutors && (IsClean || IsIncomplete || IsSuspect);
    public bool ShowEvidence => HasExecutors || IsSuspect;
    public bool ShowNextSteps => !ShowEvidence && (IsNeedsReview || IsIncomplete);
    public bool ShowReportCard => ShowChecksPanel;

    public bool ConsoleExpanded
    {
        get => _consoleExpanded;
        set
        {
            if (!Set(ref _consoleExpanded, value)) return;
            Raise(nameof(ConsoleCollapsed));
            Raise(nameof(ShowEvidenceList));
        }
    }

    public bool ConsoleCollapsed => !ConsoleExpanded;
    public bool ShowEvidenceList => ShowEvidence && !ConsoleExpanded;

    public bool HighOnly
    {
        get => _highOnly;
        set
        {
            if (!Set(ref _highOnly, value)) return;
            Raise(nameof(IsFilterAll));
            Findings.Clear();
            foreach (var f in AllFindings.Where(f => !value || f.IsHigh)) Findings.Add(f);
        }
    }

    public bool IsFilterAll => !HighOnly;
    public string Toast { get => _toast; private set { Set(ref _toast, value); Raise(nameof(HasToast)); } }
    public bool HasToast => !string.IsNullOrEmpty(Toast);
    public MainViewModel Main => _main;

    public RelayCommand ToggleConsoleCommand { get; }
    public RelayCommand SetFindingFilterCommand { get; }
    public RelayCommand CopyReportIdCommand { get; }
    public RelayCommand OpenFolderCommand { get; }
    public RelayCommand SaveReportCommand { get; }

    private void Copy(string text)
    {
        _ = _main.CopyAsync(text);
        ShowToast("Copied to clipboard");
    }

    private async Task SaveAsync()
    {
        if (_host is null || _r.ReportPath is null) return;
        var target = await _host.PickSavePathAsync(Path.GetFileName(_r.ReportPath)).ConfigureAwait(true);
        if (string.IsNullOrEmpty(target)) return;
        try
        {
            File.Copy(_r.ReportPath, target, overwrite: true);
            ShowToast("Report saved");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            ShowToast("Could not save: " + e.Message);
        }
    }

    private async void ShowToast(string text)
    {
        Toast = text;
        await Task.Delay(1800).ConfigureAwait(true);
        if (Toast == text) Toast = "";
    }
}
