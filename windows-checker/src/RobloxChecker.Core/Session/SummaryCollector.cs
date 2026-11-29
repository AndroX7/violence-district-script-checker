using RobloxChecker.Core.Model;

namespace RobloxChecker.Core.Session;

public sealed record FindingRef(string EventId, Severity Severity, string EventType, EventOrigin Origin, string Interpretation);

/// <summary>Agregat untuk ringkasan akhir. Terbatas: hanya N temuan pertama yang disimpan detailnya.</summary>
public sealed class SummaryCollector
{
    private const int MaxFindings = 100;
    private const int MaxNotes = 100;

    public List<FindingRef> Findings { get; } = [];
    public int FindingsOmitted { get; private set; }
    public int HighCount { get; private set; }
    public int ReviewCount { get; private set; }
    public int HistoricalReviewCount { get; private set; }
    public int GapEvents { get; private set; }
    public long GapCount { get; private set; }
    public bool GapCountUnknown { get; private set; }
    public Dictionary<string, int> Unavailable { get; } = new(StringComparer.Ordinal);
    public List<string> HistoricalCoverage { get; } = [];
    public Dictionary<string, long> CountsByType { get; } = new(StringComparer.Ordinal);
    public long DuplicatesMerged { get; private set; }
    public long LinesNotWritten { get; private set; }
    public int SimulationEvents { get; private set; }

    public void Record(Observation o, Severity severity, string interpretation, bool written)
    {
        if (!written) LinesNotWritten++;
        CountsByType[o.EventType] = CountsByType.GetValueOrDefault(o.EventType) + 1;
        if (o.Origin == EventOrigin.Simulation) SimulationEvents++;

        switch (o.EventType)
        {
            case EventTypes.MonitoringGap:
                GapEvents++;
                if (long.TryParse(o.Get("count"), out var c)) GapCount += c;
                else GapCountUnknown = true;
                return;
            case EventTypes.CheckUnavailable:
                var key = o.Get("check") ?? o.Source;
                Unavailable[key] = Unavailable.GetValueOrDefault(key) + 1;
                return;
            case EventTypes.HistoricalCoverage:
                if (HistoricalCoverage.Count < MaxNotes)
                    HistoricalCoverage.Add($"{o.Source}: " + string.Join("; ", o.Evidence.Select(kv => $"{kv.Key}={kv.Value}")));
                return;
        }

        if (severity < Severity.Review || o.Category is EventCategory.Coverage or EventCategory.Session || o.Origin == EventOrigin.CheckerSelf)
            return;

        if (o.Origin == EventOrigin.Historical) HistoricalReviewCount++;
        else if (severity == Severity.High) HighCount++;
        else ReviewCount++;

        if (Findings.Count < MaxFindings)
            Findings.Add(new FindingRef(o.EventId ?? o.EnrichesEventId ?? "-", severity, o.EventType, o.Origin, interpretation));
        else
            FindingsOmitted++;
    }

    /// <summary>Duplikat yang digabung tetap dihitung; untuk MONITORING_GAP jumlah event terlewatnya ikut dijumlahkan.</summary>
    public void RecordRepeat(Observation first, long count)
    {
        DuplicatesMerged += count - 1;
        if (first.EventType != EventTypes.MonitoringGap) return;
        GapEvents += (int)Math.Min(int.MaxValue, count - 1);
        if (long.TryParse(first.Get("count"), out var c)) GapCount += c * (count - 1);
        else GapCountUnknown = true;
    }
}
