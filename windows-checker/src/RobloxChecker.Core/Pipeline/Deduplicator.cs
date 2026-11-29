using System.Text;
using RobloxChecker.Core.Model;

namespace RobloxChecker.Core.Pipeline;

/// <summary>
/// Event identik dalam jendela waktu digabung: kemunculan pertama ditulis langsung, sisanya hanya dihitung,
/// lalu satu REPEAT_SUMMARY (EventId sama, jumlah, waktu pertama/terakhir) ditulis saat jendela berakhir.
/// </summary>
public sealed class Deduplicator
{
    private static readonly HashSet<string> VolatileKeys = new(StringComparer.OrdinalIgnoreCase)
        { "late_by", "record_id", "utc_time", "detected_by" };

    private readonly TimeSpan _window;
    private readonly int _maxEntries;
    private readonly Dictionary<string, Entry> _entries = new(StringComparer.Ordinal);

    public Deduplicator(TimeSpan window, int maxEntries)
    {
        _window = window;
        _maxEntries = maxEntries;
    }

    public int Count => _entries.Count;

    public sealed class Entry
    {
        public required string EventId { get; init; }
        public required Observation First { get; init; }
        public DateTimeOffset FirstSeen { get; init; }
        public DateTimeOffset LastSeen { get; set; }
        public long Count { get; set; } = 1;
    }

    public static string KeyOf(Observation o)
    {
        var sb = new StringBuilder(128);
        sb.Append(o.EventType).Append('|').Append(o.Source).Append('|').Append(o.Origin)
          .Append('|').Append(o.Subject?.Key).Append('|').Append(o.Actor?.Key);
        foreach (var kv in o.Evidence)
        {
            if (VolatileKeys.Contains(kv.Key)) continue;
            sb.Append('|').Append(kv.Key).Append('=').Append(kv.Value);
        }
        return sb.ToString();
    }

    /// <summary>Return EventId asli kalau duplikat; null kalau baru (dan didaftarkan dengan newEventId).</summary>
    public string? CheckDuplicate(Observation o, Func<string> newEventId, List<Entry> evicted)
    {
        var key = KeyOf(o);
        if (_entries.TryGetValue(key, out var existing))
        {
            existing.Count++;
            if (o.EventTime > existing.LastSeen) existing.LastSeen = o.EventTime;
            return existing.EventId;
        }
        if (_entries.Count >= _maxEntries) EvictOldest(evicted);
        var id = newEventId();
        _entries[key] = new Entry { EventId = id, First = o, FirstSeen = o.EventTime, LastSeen = o.EventTime };
        o.EventId = id;
        return null;
    }

    /// <summary>Lepas entri yang jendelanya habis. Hanya entri dengan Count &gt; 1 yang perlu diringkas.</summary>
    public void Expire(DateTimeOffset now, List<Entry> expired)
    {
        List<string>? remove = null;
        foreach (var (key, entry) in _entries)
        {
            if (now - entry.First.ReceivedTime < _window) continue;
            (remove ??= []).Add(key);
            if (entry.Count > 1) expired.Add(entry);
        }
        if (remove is null) return;
        foreach (var k in remove) _entries.Remove(k);
    }

    public void Flush(List<Entry> expired)
    {
        foreach (var entry in _entries.Values)
            if (entry.Count > 1) expired.Add(entry);
        _entries.Clear();
    }

    private void EvictOldest(List<Entry> evicted)
    {
        string? oldestKey = null;
        Entry? oldest = null;
        foreach (var (key, entry) in _entries)
        {
            if (oldest is null || entry.First.ReceivedTime < oldest.First.ReceivedTime)
            {
                oldest = entry;
                oldestKey = key;
            }
        }
        if (oldestKey is null) return;
        _entries.Remove(oldestKey);
        if (oldest!.Count > 1) evicted.Add(oldest);
    }
}
