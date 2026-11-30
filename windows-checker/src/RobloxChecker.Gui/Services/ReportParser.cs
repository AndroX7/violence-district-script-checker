using System.Globalization;
using System.Text.RegularExpressions;
using RobloxChecker.Core.Model;

namespace RobloxChecker.Gui.Services;

/// <summary>Satu baris event dari laporan .txt (format ReportFormatter).</summary>
internal sealed class ReportEvent
{
    public required DateTimeOffset Timestamp { get; init; }
    public required string EventId { get; init; }
    public required Severity Severity { get; init; }
    /// <summary>Tanpa akhiran ".ENRICHMENT".</summary>
    public required string EventType { get; init; }
    public required bool IsEnrichment { get; init; }
    /// <summary>Source tanpa prefix origin (HISTORICAL:, SIMULASI:, CHECKER_SELF:).</summary>
    public required string Source { get; init; }
    public required EventOrigin Origin { get; init; }
    public required IReadOnlyList<KeyValuePair<string, string>> Evidence { get; init; }
    public required string Interpretation { get; init; }

    public string? Get(string key)
    {
        foreach (var kv in Evidence)
            if (string.Equals(kv.Key, key, StringComparison.OrdinalIgnoreCase)) return kv.Value;
        return null;
    }

    public bool IsFinding => Severity >= Severity.Review && Origin != EventOrigin.CheckerSelf && !ReportParser.CoverageTypes.Contains(EventType);
}

/// <summary>
/// Parser laporan yang ditulis checker. Laporan adalah satu-satunya sumber data lengkap (path, hash, provenance);
/// GUI tidak mengubah pipeline, hanya membaca hasilnya. Kolom dipisah " | " dan data event tidak bisa memuat '|'
/// (Sanitizer menggantinya dengan '¦'), jadi split aman.
/// </summary>
internal static partial class ReportParser
{
    private const int Columns = 9;

    /// <summary>Event tentang cakupan pemeriksaan, bukan indikasi (sama dengan EventCategory.Coverage di Core).</summary>
    public static readonly HashSet<string> CoverageTypes = new(StringComparer.Ordinal)
    {
        EventTypes.CheckUnavailable, EventTypes.MonitoringGap, EventTypes.FeatureDisabled, EventTypes.FeatureStatus,
        EventTypes.ResourceStats, EventTypes.ResourceThrottle, EventTypes.ConfigWarning, EventTypes.IndicatorRejected,
        EventTypes.HistoricalCoverage, EventTypes.Repeat,
    };

    [GeneratedRegex(@"(?:^|; )([a-z][a-z0-9_]*)=", RegexOptions.CultureInvariant)]
    private static partial Regex EvidenceKey();

    public static bool TryParseLine(string line, out ReportEvent? ev)
    {
        ev = null;
        if (line.Length < 30 || !char.IsAsciiDigit(line[0])) return false;
        var cols = line.Split(" | ", Columns);
        if (cols.Length != Columns) return false;
        if (!DateTimeOffset.TryParseExact(cols[0], "yyyy-MM-dd'T'HH:mm:ss.fffzzz", CultureInfo.InvariantCulture, DateTimeStyles.None, out var ts))
            return false;

        var type = cols[5];
        var enrichment = type.EndsWith(".ENRICHMENT", StringComparison.Ordinal);
        if (enrichment) type = type[..^".ENRICHMENT".Length];

        var source = cols[6];
        var origin = EventOrigin.Live;
        foreach (var (prefix, o) in OriginPrefixes)
        {
            if (!source.StartsWith(prefix, StringComparison.Ordinal)) continue;
            origin = o;
            source = source[prefix.Length..];
            break;
        }

        ev = new ReportEvent
        {
            Timestamp = ts,
            EventId = cols[3],
            Severity = cols[4] switch { "HIGH" => Severity.High, "REVIEW" => Severity.Review, _ => Severity.Info },
            EventType = type,
            IsEnrichment = enrichment,
            Source = source,
            Origin = origin,
            Evidence = ParseEvidence(cols[7]),
            Interpretation = cols[8],
        };
        return true;
    }

    public static List<ReportEvent> ParseFile(string path)
    {
        var events = new List<ReportEvent>();
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var reader = new StreamReader(stream);
        while (reader.ReadLine() is { } line)
            if (TryParseLine(line, out var ev)) events.Add(ev!);
        return events;
    }

    /// <summary>Event INFO yang tetap dibutuhkan layar hasil (provenance, script, status fitur, sinyal executor).</summary>
    private static readonly HashSet<string> ResultInfoTypes = new(StringComparer.Ordinal)
    {
        EventTypes.FeatureStatus, EventTypes.ExecutableProvenance, EventTypes.ExecutorScriptCaptured, EventTypes.ExecutorFolderFound,
        EventTypes.ExecutorFolderPattern, EventTypes.ExecutorBehaviorSuspected, EventTypes.HistoricalExecution, EventTypes.LocalIpcToRoblox,
        EventTypes.ProcessHandleToRoblox, EventTypes.OverlayOverRoblox, EventTypes.UnsignedUserProcess, EventTypes.ExecutorScriptDeleted,
        EventTypes.SecureBootStatus, EventTypes.RobloxLogExecutorTrace,
    };

    /// <summary>
    /// Untuk layar hasil: laporan bisa sampai puluhan MiB, jadi hanya event yang dipakai yang disimpan; sisanya dihitung.
    /// </summary>
    public static (List<ReportEvent> Events, int Info, int Total) ParseForResult(string path)
    {
        var kept = new List<ReportEvent>();
        int info = 0, total = 0;
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var reader = new StreamReader(stream);
        while (reader.ReadLine() is { } line)
        {
            if (!TryParseLine(line, out var ev)) continue;
            var e = ev!;
            if (!e.IsEnrichment)
            {
                total++;
                if (e.Severity == Severity.Info) info++;
            }
            if (KeepForResult(e)) kept.Add(e);
        }
        return (kept, info, total);
    }

    private static bool KeepForResult(ReportEvent e)
    {
        if (e.IsEnrichment)
        {
            var path = e.Get("path");
            return e.EventType == EventTypes.ProcessIdentityInfo
                   || path is not null && path.EndsWith("RobloxPlayerBeta.exe", StringComparison.OrdinalIgnoreCase);
        }
        return e.Severity >= Severity.Review || ResultInfoTypes.Contains(e.EventType);
    }

    public static List<KeyValuePair<string, string>> ParseEvidence(string text)
    {
        var result = new List<KeyValuePair<string, string>>();
        var matches = EvidenceKey().Matches(text);
        for (var i = 0; i < matches.Count; i++)
        {
            var m = matches[i];
            var valueStart = m.Index + m.Length;
            var valueEnd = i + 1 < matches.Count ? matches[i + 1].Index : text.Length;
            result.Add(new(m.Groups[1].Value, text[valueStart..valueEnd]));
        }
        return result;
    }

    private static readonly (string Prefix, EventOrigin Origin)[] OriginPrefixes =
    [
        ("HISTORICAL:", EventOrigin.Historical),
        ("SIMULASI:", EventOrigin.Simulation),
        ("CHECKER_SELF:", EventOrigin.CheckerSelf),
    ];
}

/// <summary>
/// Membaca baris baru dari laporan yang sedang ditulis (writer membuka file dengan FileShare.Read, flush tiap ~1 dtk).
/// Hanya dipanggil dari satu thread.
/// </summary>
internal sealed class ReportTailer : IDisposable
{
    private readonly string _path;
    private FileStream? _stream;
    private StreamReader? _reader;
    private string _partial = "";

    public ReportTailer(string path) => _path = path;

    public List<string> ReadNewLines()
    {
        var lines = new List<string>();
        try
        {
            if (_stream is null)
            {
                _stream = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                _reader = new StreamReader(_stream);
            }
            var chunk = _reader!.ReadToEnd();
            if (chunk.Length == 0) return lines;
            var text = _partial + chunk;
            var start = 0;
            int nl;
            while ((nl = text.IndexOf('\n', start)) >= 0)
            {
                lines.Add(text[start..nl].TrimEnd('\r'));
                start = nl + 1;
            }
            _partial = text[start..];
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        return lines;
    }

    public void Dispose()
    {
        _reader?.Dispose();
        _stream?.Dispose();
    }
}
