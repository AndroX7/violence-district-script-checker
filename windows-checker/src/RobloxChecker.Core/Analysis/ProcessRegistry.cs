using RobloxChecker.Core.Model;

namespace RobloxChecker.Core.Analysis;

/// <summary>Cocokkan file image dengan nama proses Roblox yang dikonfigurasi.</summary>
public sealed class RobloxMatcher
{
    private readonly HashSet<string> _names;

    public RobloxMatcher(IEnumerable<string> processNames) =>
        _names = new HashSet<string>(processNames, StringComparer.OrdinalIgnoreCase);

    public bool IsRobloxName(string? exeName) => exeName is not null && _names.Contains(exeName);

    public bool IsRobloxImage(string? imagePath)
    {
        if (string.IsNullOrEmpty(imagePath)) return false;
        var name = FileName(imagePath);
        if (!_names.Contains(name)) return false;
        // Windows10Universal.exe adalah host UWP generik; hanya dianggap Roblox bila paketnya Roblox.
        if (name.Equals("Windows10Universal.exe", StringComparison.OrdinalIgnoreCase))
            return imagePath.Contains("ROBLOXCORPORATION", StringComparison.OrdinalIgnoreCase);
        return true;
    }

    public static string FileName(string path)
    {
        var i = path.LastIndexOfAny(['\\', '/']);
        return i >= 0 ? path[(i + 1)..] : path;
    }
}

/// <summary>
/// Daftar proses yang diketahui beserta masa hidupnya, untuk memetakan (PID, waktu event) ke identitas yang benar
/// walaupun PID sudah dipakai ulang. Terbatas jumlah entrinya.
/// </summary>
public sealed class ProcessRegistry
{
    private static readonly TimeSpan StartTolerance = TimeSpan.FromSeconds(2);
    private readonly int _maxEntries;
    private readonly List<Entry> _entries = [];
    private readonly Lock _lock = new();

    public ProcessRegistry(int maxEntries = 4096) => _maxEntries = maxEntries;

    public sealed class Entry
    {
        public required int Pid { get; init; }
        public DateTimeOffset? Start { get; set; }
        public DateTimeOffset? End { get; set; }
        public string? Guid { get; set; }
        public string? Image { get; set; }
        public ProcessIdentity Identity => new(Pid, Start, Guid);
    }

    public void Register(int pid, DateTimeOffset? start, string? guid, string? image)
    {
        lock (_lock)
        {
            var existing = FindExact(pid, start, guid);
            if (existing is not null)
            {
                existing.Guid ??= guid;
                existing.Image ??= image;
                existing.Start ??= start;
                return;
            }
            if (_entries.Count >= _maxEntries)
            {
                var victim = _entries.FindIndex(e => e.End is not null);
                _entries.RemoveAt(victim >= 0 ? victim : 0);
            }
            _entries.Add(new Entry { Pid = pid, Start = start, Guid = guid, Image = image });
        }
    }

    public void MarkExited(ProcessIdentity id, DateTimeOffset end)
    {
        lock (_lock)
        {
            var e = FindExact(id.Pid, id.StartTime, id.ProcessGuid);
            if (e is not null) e.End ??= end;
        }
    }

    /// <summary>Identitas kanonik untuk PID pada waktu event. Null kalau tidak diketahui.</summary>
    public ProcessIdentity? Resolve(int pid, string? guid, DateTimeOffset eventTime)
    {
        lock (_lock)
        {
            if (!string.IsNullOrEmpty(guid))
            {
                foreach (var e in _entries)
                    if (string.Equals(e.Guid, guid, StringComparison.OrdinalIgnoreCase)) return e.Identity;
            }
            Entry? best = null;
            foreach (var e in _entries)
            {
                if (e.Pid != pid) continue;
                if (e.Start is { } s && s - StartTolerance > eventTime) continue;
                if (e.End is { } end && end + StartTolerance < eventTime) continue;
                if (best is null || (e.Start ?? DateTimeOffset.MinValue) > (best.Start ?? DateTimeOffset.MinValue)) best = e;
            }
            return best?.Identity;
        }
    }

    public string? ImageOf(ProcessIdentity id)
    {
        lock (_lock) return FindExact(id.Pid, id.StartTime, id.ProcessGuid)?.Image;
    }

    private Entry? FindExact(int pid, DateTimeOffset? start, string? guid)
    {
        foreach (var e in _entries)
        {
            if (!string.IsNullOrEmpty(guid) && string.Equals(e.Guid, guid, StringComparison.OrdinalIgnoreCase)) return e;
            if (e.Pid != pid) continue;
            if (start is null || e.Start is null) { if (start is null && e.Start is null) return e; continue; }
            if ((e.Start.Value - start.Value).Duration() <= StartTolerance) return e;
        }
        return null;
    }
}
