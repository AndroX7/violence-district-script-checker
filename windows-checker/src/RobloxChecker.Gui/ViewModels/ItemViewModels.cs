using System.Globalization;
using RobloxChecker.Core.Model;
using RobloxChecker.Gui.Services;

namespace RobloxChecker.Gui.ViewModels;

internal enum StageState { Waiting, Running, Done }

internal sealed class ScanModeOption : Observable
{
    private bool _isSelected;

    public ScanModeOption(ScanKind kind, string title, string duration, string description, string badge, Action<ScanKind> select)
    {
        Kind = kind;
        Title = title;
        Duration = duration;
        Description = description;
        Badge = badge;
        SelectCommand = new RelayCommand(() => select(kind));
    }

    public ScanKind Kind { get; }
    public string Title { get; }
    public string Duration { get; }
    public string Description { get; }
    public string Badge { get; }
    public bool IsQuick => Kind == ScanKind.Quick;
    public bool IsFull => Kind == ScanKind.Full;
    public bool IsLive => Kind == ScanKind.Live;
    public bool IsSelected { get => _isSelected; set => Set(ref _isSelected, value); }
    public RelayCommand SelectCommand { get; }
}

internal sealed class StageViewModel : Observable
{
    private StageState _state;
    private string _meta = "";
    private bool _metaWarn;

    public StageViewModel(string title) => Title = title;

    public string Title { get; }

    public StageState State
    {
        get => _state;
        set
        {
            if (!Set(ref _state, value)) return;
            Raise(nameof(IsDone));
            Raise(nameof(IsRunning));
            Raise(nameof(IsWaiting));
        }
    }

    public bool IsDone => State == StageState.Done;
    public bool IsRunning => State == StageState.Running;
    public bool IsWaiting => State == StageState.Waiting;
    public string Meta { get => _meta; set => Set(ref _meta, value); }
    public bool MetaWarn { get => _metaWarn; set => Set(ref _metaWarn, value); }
}

/// <summary>Satu baris console. Level: INFO/REVIEW/HIGH/OK/SYS/ERROR.</summary>
internal sealed class LogLineViewModel
{
    public LogLineViewModel(DateTimeOffset time, string level, string text, Severity severity)
    {
        Time = time.ToLocalTime().ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture);
        Level = level;
        Text = text;
        Severity = severity;
    }

    public string Time { get; }
    public string Level { get; }
    public string Text { get; }
    public Severity Severity { get; }
    public bool IsHigh => Level == "HIGH";
    public bool IsReview => Level == "REVIEW";
    public bool IsOk => Level == "OK";
    public bool IsSys => Level is "SYS" or "ERROR";
    public bool IsInfo => Level == "INFO";
    public string Copy => $"{Time} {Level,-6} {Text}";

    public static LogLineViewModel From(ReportEvent e)
    {
        var level = e.Severity switch { Severity.High => "HIGH", Severity.Review => "REVIEW", _ => "INFO" };
        var parts = new List<string>(4);
        void Add(string key, string? value)
        {
            if (parts.Count >= 3 || string.IsNullOrWhiteSpace(value)) return;
            if (value.Contains('\\') || value.Contains('/') && !value.Contains("://", StringComparison.Ordinal)) value = ShortPath(value);
            if (value.Length > 70) value = value[..67] + "…";
            parts.Add($"{key}={value}");
        }
        foreach (var key in PreferredKeys) Add(key, e.Get(key));
        foreach (var kv in e.Evidence)
        {
            if (parts.Count >= 3) break;
            if (PreferredKeys.Contains(kv.Key) || SkippedKeys.Contains(kv.Key) || kv.Key.EndsWith("_event", StringComparison.Ordinal)) continue;
            Add(kv.Key, kv.Value);
        }
        var type = e.IsEnrichment ? e.EventType + ".ENRICHMENT" : e.EventType;
        var origin = e.Origin == EventOrigin.Historical ? "HISTORICAL " : "";
        return new LogLineViewModel(e.Timestamp, level, $"{origin}{type}  {string.Join(" · ", parts)}", e.Severity);
    }

    private static readonly string[] PreferredKeys =
    [
        "feature", "status", "check", "actor_name", "name", "rights", "signals", "level", "executor_root", "relative",
        "path", "actor_image", "image_loaded", "driver", "pipe_name", "destination_ip", "downloaded_from", "reason",
    ];

    private static readonly HashSet<string> SkippedKeys = new(StringComparer.Ordinal)
    {
        "subject", "actor", "note", "preview", "start", "subject_image", "target", "target_image",
    };

    /// <summary>Path panjang → dua segmen terakhir ("…\Solara\Solara.exe").</summary>
    private static string ShortPath(string value)
    {
        var segments = value.Split('\\', '/');
        return segments.Length <= 3 ? value : "…" + (value.Contains('\\') ? "\\" : "/") + string.Join(value.Contains('\\') ? "\\" : "/", segments[^2..]);
    }
}

internal sealed class SignalViewModel
{
    public SignalViewModel(SignalChip chip)
    {
        Letter = chip.Letter.ToString();
        Label = chip.Label;
    }

    public string Letter { get; }
    public string Label { get; }
}

internal sealed class FactViewModel
{
    public FactViewModel(string key, string value, bool bad)
    {
        Key = key;
        Value = value;
        Bad = bad;
    }

    public string Key { get; }
    public string Value { get; }
    public bool Bad { get; }
}

internal sealed class TrailStepViewModel
{
    public TrailStepViewModel(TrailStep step, int index, Action<string> copy)
    {
        Index = index;
        Label = $"{index} · {step.Label}";
        Text = step.Text;
        Url = step.Url;
        Tag = step.Tag;
        IsDownload = step.Kind == TrailKind.Download;
        IsLocation = step.Kind == TrailKind.Location;
        IsScript = step.Kind == TrailKind.Script;
        Facts = step.Facts.Select(f => new FactViewModel(f.Key, f.Value, f.Bad)).ToList();
        var full = string.IsNullOrEmpty(step.Url) ? step.Text : $"{step.Text} {step.Url}".Trim();
        CopyCommand = new RelayCommand(() => copy(step.Url ?? step.Text));
        CopyText = full;
    }

    public int Index { get; }
    public string Label { get; }
    public string Text { get; }
    public string? Url { get; }
    public bool HasUrl => !string.IsNullOrEmpty(Url);
    public string? Tag { get; }
    public bool HasTag => !string.IsNullOrEmpty(Tag);
    public bool IsDownload { get; }
    public bool IsLocation { get; }
    public bool IsScript { get; }
    public IReadOnlyList<FactViewModel> Facts { get; }
    public string CopyText { get; }
    public RelayCommand CopyCommand { get; }
}

internal sealed class ExecutorViewModel
{
    public ExecutorViewModel(ExecutorFinding e, Action<string> copy)
    {
        Name = e.Name;
        Initials = e.Initials;
        IsRunning = e.IsRunning;
        Subtitle = e.Subtitle;
        ConfidenceText = e.ConfidenceText;
        IsHigh = e.Level == Severity.High;
        IsReview = e.Level == Severity.Review;
        Signals = e.Signals.Select(s => new SignalViewModel(s)).ToList();
        Bars = Enumerable.Range(0, 5).Select(i => i < e.Confidence).ToList();
        Trail = e.Trail.Select((t, i) => new TrailStepViewModel(t, i + 1, copy)).ToList();
    }

    public string Name { get; }
    public string Initials { get; }
    public bool IsRunning { get; }
    public bool IsNotRunning => !IsRunning;
    public string Subtitle { get; }
    public string ConfidenceText { get; }
    public bool IsHigh { get; }
    public bool IsReview { get; }
    public string SeverityText => IsHigh ? "HIGH" : IsReview ? "REVIEW" : "INFO";
    public IReadOnlyList<SignalViewModel> Signals { get; }
    public IReadOnlyList<bool> Bars { get; }
    public IReadOnlyList<TrailStepViewModel> Trail { get; }
}

internal sealed class DetailViewModel
{
    public DetailViewModel(string key, string value)
    {
        Key = key;
        Value = value;
    }

    public string Key { get; }
    public string Value { get; }
}

internal sealed class FindingViewModel : Observable
{
    private bool _isExpanded;

    public FindingViewModel(FindingItem f)
    {
        Title = f.Title;
        Why = f.Why;
        IsHigh = f.Severity == Severity.High;
        SeverityText = f.Historical ? "HISTORY" : f.Severity == Severity.High ? "HIGH" : "REVIEW";
        Details = f.Details.Select(d => new DetailViewModel(d.Key, d.Value)).ToList();
        CheckerNote = f.CheckerNote;
        Hint = f.Hint ?? "Not an automatic ban. The admin reviews this together with your screen share.";
        ToggleCommand = new RelayCommand(() => IsExpanded = !IsExpanded);
    }

    public string Title { get; }
    public string Why { get; }
    public bool IsHigh { get; }
    public bool IsReview => !IsHigh;
    public string SeverityText { get; }
    public IReadOnlyList<DetailViewModel> Details { get; }
    public string CheckerNote { get; }
    public string Hint { get; }
    public bool IsExpanded { get => _isExpanded; set => Set(ref _isExpanded, value); }
    public RelayCommand ToggleCommand { get; }
}

internal sealed class CheckTileViewModel
{
    public CheckTileViewModel(CheckTile t)
    {
        Key = t.Key;
        Title = t.Title;
        Detail = t.Detail;
        IsPass = t.State == CheckState.Pass;
        IsFlag = t.State == CheckState.Flag;
        IsNotAvailable = t.State == CheckState.NotAvailable;
        StateText = t.State switch { CheckState.Pass => "PASS", CheckState.Flag => "REVIEW", _ => "N/A" };
        Icon = t.Key switch
        {
            "executors" => "M3 5h18v13H3z M7 9l3 3-3 3",
            "scripts" => "M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z",
            "integrity" => "M12 2l8 4v6c0 5-3.5 9-8 10-4.5-1-8-5-8-10V6z",
            "memory" => "M4 4h16v16H4z M9 9h6v6H9z",
            "overlays" => "M3 3h18v18H3z M3 9h18",
            "drivers" => "M6 6h12v12H6z M9 2v4 M15 2v4 M9 18v4 M15 18v4 M2 9h4 M2 15h4 M18 9h4 M18 15h4",
            "history" => "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18 M12 7v5l3 2",
            "network" => "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18 M3 12h18 M12 3c3 3 3 15 0 18 M12 3c-3 3-3 15 0 18",
            "uptime" => "M3 12h4l3-7 4 14 3-7h4",
            _ => "M5 12h14 M12 5l7 7-7 7",
        };
    }

    public string Key { get; }
    public string Title { get; }
    public string Detail { get; }
    public bool IsPass { get; }
    public bool IsFlag { get; }
    public bool IsNotAvailable { get; }
    public string StateText { get; }
    public string Icon { get; }
}
