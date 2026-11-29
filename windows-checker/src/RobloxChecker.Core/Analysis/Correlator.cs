using RobloxChecker.Core.Model;

namespace RobloxChecker.Core.Analysis;

/// <summary>
/// Korelasi bukti per pasangan (proses pelaku, proses target) dalam jendela waktu terbatas berdasarkan waktu kejadian.
///
/// Aturan SUSPECTED_INJECTION (HIGH):
///   dalam jendela W, pelaku A dan target Roblox T yang sama memiliki
///   (1) REMOTE_THREAD_OBSERVED A→T, DAN
///   (2) PROCESS_ACCESS_OBSERVED A→T dengan hak tulis/operasi memori atau pembuatan thread.
///   IMAGE_LOAD_OBSERVED ke T dari folder yang sama dengan image A dicantumkan sebagai bukti pendukung.
/// Satu temuan per pasangan per jendela. Aktivitas checker sendiri tidak ikut dikorelasikan.
/// </summary>
public sealed class Correlator
{
    private enum Kind { RemoteThread, WriteAccess, ImageLoad }

    private sealed record Item(Kind Kind, string? ActorKey, string TargetKey, DateTimeOffset EventTime, string EventId,
        string? ActorImage, string? TargetImage, string? LoadedImage, ProcessIdentity? Actor, ProcessIdentity? Target);

    private readonly TimeSpan _window;
    private readonly TimeSpan _lateTolerance;
    private readonly int _maxEntries;
    private readonly LinkedList<Item> _items = new();
    private readonly Dictionary<string, DateTimeOffset> _emitted = new(StringComparer.Ordinal);

    public Correlator(TimeSpan window, TimeSpan lateTolerance, int maxEntries)
    {
        _window = window;
        _lateTolerance = lateTolerance;
        _maxEntries = maxEntries;
    }

    public int Count => _items.Count;
    public long Evicted { get; private set; }
    public TimeSpan Window => _window;

    public List<Observation> Add(Observation o, DateTimeOffset now)
    {
        var results = new List<Observation>(0);
        if (o.Origin is EventOrigin.CheckerSelf || o.EventId is null || o.Subject is null) return results;

        Kind kind;
        switch (o.EventType)
        {
            case EventTypes.RemoteThreadObserved: kind = Kind.RemoteThread; break;
            case EventTypes.ProcessAccessObserved when RuleEngine.IsWriteCapable(o.Get("granted_access")): kind = Kind.WriteAccess; break;
            case EventTypes.ImageLoadObserved: kind = Kind.ImageLoad; break;
            default: return results;
        }

        Prune(now);
        var item = new Item(kind, o.Actor?.Key, o.Subject.Key, o.EventTime, o.EventId, o.ActorImage, o.SubjectImage,
            o.Get("image_loaded"), o.Actor, o.Subject);
        if (_items.Count >= _maxEntries)
        {
            _items.RemoveFirst();
            Evicted++;
        }
        _items.AddLast(item);

        if (kind is Kind.ImageLoad || item.ActorKey is null || item.ActorKey == item.TargetKey) return results;

        var counterpart = kind == Kind.RemoteThread ? Kind.WriteAccess : Kind.RemoteThread;
        Item? match = null;
        foreach (var other in _items)
        {
            if (other.Kind == counterpart && other.ActorKey == item.ActorKey && other.TargetKey == item.TargetKey &&
                (other.EventTime - item.EventTime).Duration() <= _window)
            {
                match = other;
                break;
            }
        }
        if (match is null) return results;

        var pairKey = item.ActorKey + "->" + item.TargetKey;
        if (_emitted.TryGetValue(pairKey, out var last) && (item.EventTime - last).Duration() <= _window) return results;
        _emitted[pairKey] = item.EventTime;

        var thread = kind == Kind.RemoteThread ? item : match;
        var access = kind == Kind.WriteAccess ? item : match;
        var finding = new Observation
        {
            EventType = EventTypes.SuspectedInjection,
            Source = "Correlator",
            EventTime = item.EventTime > match.EventTime ? item.EventTime : match.EventTime,
            Origin = o.Origin,
            Category = EventCategory.Interpretation,
            Subject = item.Target,
            SubjectImage = item.TargetImage,
            Actor = item.Actor,
            ActorImage = item.ActorImage,
        };
        finding.With("rule", "REMOTE_THREAD + PROCESS_ACCESS(tulis) pada pasangan yang sama dalam jendela korelasi")
               .With("window_s", ((int)_window.TotalSeconds).ToString(System.Globalization.CultureInfo.InvariantCulture))
               .With("remote_thread_event", thread.EventId)
               .With("process_access_event", access.EventId)
               .With("actor", item.Actor?.ToString())
               .With("actor_image", item.ActorImage)
               .With("target", item.Target?.ToString())
               .With("target_image", item.TargetImage);

        var actorDir = DirectoryOf(item.ActorImage);
        if (actorDir is not null)
        {
            foreach (var other in _items)
            {
                if (other.Kind == Kind.ImageLoad && other.TargetKey == item.TargetKey &&
                    (other.EventTime - item.EventTime).Duration() <= _window &&
                    string.Equals(DirectoryOf(other.LoadedImage), actorDir, StringComparison.OrdinalIgnoreCase))
                {
                    finding.With("supporting_image_load_event", other.EventId).With("supporting_image", other.LoadedImage);
                    break;
                }
            }
        }
        results.Add(finding);
        return results;
    }

    private void Prune(DateTimeOffset now)
    {
        var horizon = now - _window - _lateTolerance;
        while (_items.First is { } first && first.Value.EventTime < horizon) _items.RemoveFirst();
        if (_emitted.Count > 256)
        {
            foreach (var key in _emitted.Where(kv => kv.Value < horizon).Select(kv => kv.Key).ToList()) _emitted.Remove(key);
        }
    }

    private static string? DirectoryOf(string? path)
    {
        if (string.IsNullOrEmpty(path)) return null;
        var i = path.LastIndexOfAny(['\\', '/']);
        return i > 0 ? path[..i] : null;
    }
}
