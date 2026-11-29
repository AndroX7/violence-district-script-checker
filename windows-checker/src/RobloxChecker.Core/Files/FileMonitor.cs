using System.Globalization;
using RobloxChecker.Core.Config;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Pipeline;

namespace RobloxChecker.Core.Files;

/// <summary>
/// Pantau folder versi Roblox (exe/dll/konfigurasi) dan folder induk "Versions" (deteksi update).
/// Tidak ada scan rekursif ke seluruh drive/profil. Observasi dicatat segera; hashing menyusul lewat HashWorker.
/// Buffer overflow FileSystemWatcher → MONITORING_GAP + rescan pembanding terhadap listing terakhir.
/// </summary>
public sealed class FileMonitor : IDisposable
{
    private const string Source = "FileWatcher";
    private readonly EventBus _bus;
    private readonly CheckerConfig _config;
    private readonly HashSet<string> _extensions;
    private readonly List<FileSystemWatcher> _watchers = [];
    private readonly Dictionary<string, (long Size, DateTime Mtime)> _listing = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _watchedVersionDirs = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _validationDirs = new(StringComparer.OrdinalIgnoreCase);
    private readonly Lock _lock = new();
    private long _overflows;

    public FileMonitor(EventBus bus, CheckerConfig config)
    {
        _bus = bus;
        _config = config;
        _extensions = new HashSet<string>(config.WatchedExtensions, StringComparer.OrdinalIgnoreCase);
    }

    public long Overflows => Interlocked.Read(ref _overflows);
    public IReadOnlyCollection<string> WatchedVersionDirs { get { lock (_lock) return _watchedVersionDirs.ToList(); } }
    public event Action<string>? VersionDirAdded;

    public List<string> Start(IEnumerable<string> versionDirs, IEnumerable<string> versionRoots)
    {
        var problems = new List<string>();
        foreach (var root in versionRoots)
        {
            try
            {
                var w = new FileSystemWatcher(root)
                {
                    IncludeSubdirectories = false,
                    NotifyFilter = NotifyFilters.DirectoryName,
                    InternalBufferSize = 16 * 1024,
                };
                w.Created += (_, e) => OnVersionDirCreated(e.FullPath);
                w.Deleted += (_, e) => Publish(EventTypes.FileDeleted, e.FullPath, "versions_root");
                w.Error += (_, e) => OnError(root, e.GetException());
                w.EnableRaisingEvents = true;
                lock (_lock) _watchers.Add(w);
            }
            catch (Exception e) when (e is ArgumentException or IOException or UnauthorizedAccessException or PlatformNotSupportedException)
            {
                problems.Add($"{root}: {e.Message}");
            }
        }
        foreach (var dir in versionDirs.Take(_config.MaxWatchedVersionDirs))
        {
            var problem = WatchVersionDir(dir, validation: false);
            if (problem is not null) problems.Add(problem);
        }
        return problems;
    }

    /// <summary>Tambah folder versi yang ditemukan belakangan (mis. dari path proses Roblox yang baru berjalan).</summary>
    public string? AddVersionDir(string dir) => WatchVersionDir(dir, validation: false);

    /// <summary>
    /// Validasi Windows: pantau folder uji milik tester (bukan instalasi Roblox) dengan watcher yang sama,
    /// supaya event file nyata dapat diverifikasi tanpa mengubah Roblox. Event diberi scope=validation_dir.
    /// </summary>
    public string? AddValidationDir(string dir) => WatchVersionDir(dir, validation: true);

    private string ScopeFor(string path)
    {
        lock (_lock)
            foreach (var d in _validationDirs)
                if (path.StartsWith(d.TrimEnd('\\', '/') + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(path, d, StringComparison.OrdinalIgnoreCase))
                    return "validation_dir";
        return "roblox_install";
    }

    private string? WatchVersionDir(string dir, bool validation)
    {
        lock (_lock)
        {
            if (_watchedVersionDirs.Contains(dir) || _validationDirs.Contains(dir)) return null;
            if (!validation && _watchedVersionDirs.Count >= _config.MaxWatchedVersionDirs) return $"{dir}: batas MaxWatchedVersionDirs tercapai, tidak dipantau";
        }
        try
        {
            var w = new FileSystemWatcher(dir)
            {
                IncludeSubdirectories = true,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.CreationTime,
                InternalBufferSize = 64 * 1024,
            };
            w.Created += (_, e) => OnFileEvent(EventTypes.FileCreated, e.FullPath, null);
            w.Changed += (_, e) => OnFileEvent(EventTypes.FileChanged, e.FullPath, null);
            w.Deleted += (_, e) => OnFileEvent(EventTypes.FileDeleted, e.FullPath, null);
            w.Renamed += (_, e) => OnFileEvent(EventTypes.FileRenamed, e.FullPath, e.OldFullPath);
            w.Error += (_, e) => OnError(dir, e.GetException());
            w.EnableRaisingEvents = true;
            lock (_lock)
            {
                _watchers.Add(w);
                if (validation) _validationDirs.Add(dir);
                else _watchedVersionDirs.Add(dir);
            }
        }
        catch (Exception e) when (e is ArgumentException or IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            return $"{dir}: {e.GetType().Name} HRESULT 0x{e.HResult:X8}: {e.Message}";
        }
        if (!validation) VersionDirAdded?.Invoke(dir);
        Snapshot(dir);
        return null;
    }

    /// <summary>Snapshot awal: file relevan di tingkat atas folder versi + ClientSettings. Hanya pembanding sesi, bukan baseline.</summary>
    private void Snapshot(string dir)
    {
        foreach (var file in RelevantFiles(dir))
        {
            lock (_lock) _listing[file.FullName] = (file.Length, file.LastWriteTimeUtc);
            var o = new Observation
            {
                EventType = EventTypes.FileSnapshot,
                Source = Source,
                EventTime = DateTimeOffset.Now,
                HashPath = file.FullName,
                HashPurpose = HashPurpose.Snapshot,
            };
            o.With("path", file.FullName).With("size", file.Length.ToString(CultureInfo.InvariantCulture))
             .With("last_write", Time.Iso(file.LastWriteTimeUtc)).With("version_dir", Path.GetFileName(dir)).With("scope", ScopeFor(file.FullName));
            _bus.TryPublish(o);
        }
    }

    private IEnumerable<FileInfo> RelevantFiles(string dir)
    {
        var result = new List<FileInfo>();
        try
        {
            var root = new DirectoryInfo(dir);
            foreach (var f in root.EnumerateFiles()) if (_extensions.Contains(f.Extension)) result.Add(f);
            var settings = new DirectoryInfo(Path.Combine(dir, "ClientSettings"));
            if (settings.Exists) result.AddRange(settings.EnumerateFiles());
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            var o = new Observation { EventType = EventTypes.CheckUnavailable, Source = Source, EventTime = DateTimeOffset.Now, Category = EventCategory.Coverage };
            o.With("check", "file_snapshot").With("path", dir).With("api", "DirectoryInfo.EnumerateFiles")
             .With("reason", $"{e.GetType().Name} HRESULT 0x{e.HResult:X8}: {e.Message}");
            _bus.TryPublish(o);
        }
        return result;
    }

    private void OnFileEvent(string type, string path, string? oldPath)
    {
        if (!IsRelevant(path) && (oldPath is null || !IsRelevant(oldPath))) return;
        if (type == EventTypes.FileDeleted) lock (_lock) _listing.Remove(path);
        if (oldPath is not null) lock (_lock) _listing.Remove(oldPath);
        Publish(type, path, "version_dir", oldPath);
    }

    private bool IsRelevant(string path) =>
        _extensions.Contains(Path.GetExtension(path)) || path.Contains("ClientSettings", StringComparison.OrdinalIgnoreCase);

    private void Publish(string type, string path, string kind, string? oldPath = null, string detectedBy = "watcher")
    {
        var hash = type is EventTypes.FileCreated or EventTypes.FileChanged or EventTypes.FileRenamed;
        var o = new Observation
        {
            EventType = type,
            Source = Source,
            EventTime = DateTimeOffset.Now,
            HashPath = hash ? path : null,
            HashPurpose = hash ? HashPurpose.FileChange : HashPurpose.None,
        };
        o.With("path", path).With("old_path", oldPath).With("watch_kind", kind).With("detected_by", detectedBy).With("scope", ScopeFor(path));
        if (oldPath is not null && !string.Equals(Path.GetDirectoryName(oldPath), Path.GetDirectoryName(path), StringComparison.OrdinalIgnoreCase))
            o.With("note", "rename/pindah antar folder dalam cakupan pemantauan");
        _bus.TryPublish(o);
    }

    private void OnVersionDirCreated(string dir)
    {
        var o = new Observation { EventType = EventTypes.RobloxUpdateDetected, Source = Source, EventTime = DateTimeOffset.Now };
        o.With("path", dir).With("version_dir", Path.GetFileName(dir));
        _bus.TryPublish(o);
        var problem = WatchVersionDir(dir, validation: false);
        if (problem is not null)
        {
            var gap = new Observation { EventType = EventTypes.CheckUnavailable, Source = Source, EventTime = DateTimeOffset.Now, Category = EventCategory.Coverage };
            gap.With("check", "watch_new_version_dir").With("api", "FileSystemWatcher").With("reason", problem);
            _bus.TryPublish(gap);
        }
    }

    private void OnError(string dir, Exception e)
    {
        Interlocked.Increment(ref _overflows);
        var o = new Observation { EventType = EventTypes.MonitoringGap, Source = Source, EventTime = DateTimeOffset.Now, Category = EventCategory.Coverage };
        o.With("path", dir).With("reason", e is InternalBufferOverflowException ? "buffer FileSystemWatcher overflow" : $"{e.GetType().Name} HRESULT 0x{e.HResult:X8}: {e.Message}")
         .With("lost_events", "tidak diketahui").With("action", "rescan pembanding dijalankan");
        _bus.TryPublish(o);
        Rescan(dir);
    }

    /// <summary>Bandingkan listing saat ini dengan listing terakhir untuk menemukan perubahan yang terlewat.</summary>
    public void Rescan(string dir)
    {
        bool isVersionDir;
        lock (_lock) isVersionDir = _watchedVersionDirs.Contains(dir) || _validationDirs.Contains(dir);
        if (!isVersionDir) return;
        var current = RelevantFiles(dir).ToDictionary(f => f.FullName, f => (f.Length, f.LastWriteTimeUtc), StringComparer.OrdinalIgnoreCase);
        List<(string Type, string Path)> changes = [];
        lock (_lock)
        {
            foreach (var (path, meta) in current)
            {
                if (!_listing.TryGetValue(path, out var old)) changes.Add((EventTypes.FileCreated, path));
                else if (old != meta) changes.Add((EventTypes.FileChanged, path));
                _listing[path] = meta;
            }
            var prefix = dir.TrimEnd('\\', '/') + Path.DirectorySeparatorChar;
            foreach (var path in _listing.Keys.Where(p => p.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && !current.ContainsKey(p)).ToList())
            {
                changes.Add((EventTypes.FileDeleted, path));
                _listing.Remove(path);
            }
        }
        foreach (var (type, path) in changes) Publish(type, path, "version_dir", detectedBy: "rescan");
    }

    public void Dispose()
    {
        lock (_lock)
        {
            foreach (var w in _watchers)
            {
                w.EnableRaisingEvents = false;
                w.Dispose();
            }
            _watchers.Clear();
        }
    }
}

/// <summary>
/// Bandingkan hasil hash dengan snapshot awal sesi dan (kalau ada) baseline tepercaya. Hanya dipakai dari HashWorker (satu thread).
/// </summary>
public sealed class IntegrityTracker
{
    private readonly Dictionary<string, string> _snapshot = new(StringComparer.OrdinalIgnoreCase);
    private readonly TrustedBaseline? _baseline;
    private readonly Func<IReadOnlyCollection<string>> _versionDirs;

    public IntegrityTracker(TrustedBaseline? baseline, Func<IReadOnlyCollection<string>> versionDirs)
    {
        _baseline = baseline;
        _versionDirs = versionDirs;
    }

    public void Annotate(HashJob job, FileIdentity id, Observation enrichment)
    {
        if (id.Sha256 is null) return;
        if (job.Purpose == HashPurpose.Snapshot)
        {
            if (_snapshot.Count < 4096) _snapshot[id.Path] = id.Sha256;
        }
        else if (job.Purpose == HashPurpose.FileChange)
        {
            if (_snapshot.TryGetValue(id.Path, out var before))
            {
                enrichment.With("snapshot_sha256", before)
                          .With("changed_vs_snapshot", string.Equals(before, id.Sha256, StringComparison.OrdinalIgnoreCase) ? "no" : "yes");
            }
            else
            {
                enrichment.With("snapshot_sha256", "tidak ada (file baru atau di luar snapshot)");
            }
            _snapshot[id.Path] = id.Sha256;
        }

        if (_baseline is null) return;
        foreach (var dir in _versionDirs())
        {
            var prefix = dir.TrimEnd('\\', '/') + Path.DirectorySeparatorChar;
            if (!id.Path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) continue;
            var versionName = Path.GetFileName(dir.TrimEnd('\\', '/'));
            if (!_baseline.AppliesTo(versionName))
            {
                enrichment.With("baseline_result", "not_applicable").With("baseline_note", $"baseline untuk {_baseline.RobloxVersion}, file dari {versionName}");
                return;
            }
            var expected = _baseline.ExpectedSha256(id.Path[prefix.Length..]);
            if (expected is null)
            {
                enrichment.With("baseline_result", "not_listed");
                return;
            }
            enrichment.With("baseline_sha256", expected)
                      .With("baseline_result", string.Equals(expected, id.Sha256, StringComparison.OrdinalIgnoreCase) ? "match" : "mismatch")
                      .With("baseline_source", _baseline.Source);
            return;
        }
    }
}
