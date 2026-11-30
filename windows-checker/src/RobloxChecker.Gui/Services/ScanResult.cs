using RobloxChecker.Core.Model;

namespace RobloxChecker.Gui.Services;

internal enum Verdict { Clean, NeedsReview, Suspect, Incomplete }

internal enum CheckState { Pass, Flag, NotAvailable }

internal enum TrailKind { Download, Location, Script }

internal sealed record TrailStep(TrailKind Kind, string Label, string Text, string? Url, IReadOnlyList<(string Key, string Value, bool Bad)> Facts, string? Tag = null);

internal sealed record SignalChip(char Letter, string Label);

internal sealed class ExecutorFinding
{
    public required string Name { get; init; }
    public string Initials => Name.Length >= 2 ? Name[..2].ToUpperInvariant() : Name.ToUpperInvariant();
    public bool IsRunning { get; init; }
    public string Kind { get; init; } = "";
    public string? Image { get; init; }
    public int? Pid { get; init; }
    public Severity Level { get; init; }
    public IReadOnlyList<SignalChip> Signals { get; init; } = [];
    /// <summary>0..5 bar meter.</summary>
    public int Confidence { get; init; }
    public string ConfidenceText { get; init; } = "";
    public string Subtitle { get; init; } = "";
    public IReadOnlyList<TrailStep> Trail { get; init; } = [];
}

internal sealed class FindingItem
{
    public required Severity Severity { get; init; }
    public required string EventId { get; init; }
    public required string EventType { get; init; }
    public required string Title { get; init; }
    public required string Why { get; init; }
    public bool Historical { get; init; }
    public DateTimeOffset Time { get; init; }
    public IReadOnlyList<(string Key, string Value)> Details { get; init; } = [];
    /// <summary>Interpretasi asli dari checker (bahasa Indonesia, dari RuleEngine).</summary>
    public string CheckerNote { get; init; } = "";
    public string? Hint { get; init; }
}

internal sealed record CheckTile(string Key, string Title, CheckState State, string Detail);

internal sealed class ScanResult
{
    public required Verdict Verdict { get; init; }
    public required string Headline { get; init; }
    public required string Description { get; init; }
    public string? DescriptionStrong { get; init; }
    public int High { get; init; }
    public int Review { get; init; }
    public int Info { get; init; }
    public int TotalEvents { get; init; }
    public string Mode { get; init; } = "";
    public string? ReportPath { get; init; }
    public string ReportId { get; init; } = "";
    public string RobloxSignature { get; init; } = "not verified";
    public bool RobloxSignatureOk { get; init; }
    public bool ReportComplete { get; init; } = true;
    public string StopReason { get; init; } = "";
    public IReadOnlyList<ExecutorFinding> Executors { get; init; } = [];
    public IReadOnlyList<FindingItem> Findings { get; init; } = [];
    public IReadOnlyList<CheckTile> Checks { get; init; } = [];
    public bool Simulation { get; init; }
}
