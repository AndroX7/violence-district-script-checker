using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using RobloxChecker.Core.Config;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Pipeline;

namespace RobloxChecker.Core.Files;

/// <summary>
/// Mencatat file script di folder yang sudah cocok pola executor (sinyal B). Hanya folder itu yang dibaca, tidak ada scan drive.
/// - Inventaris awal: semua file script (autoexec, scripts, workspace, tab editor, dll.) sampai batas kedalaman/jumlah.
/// - Selama sesi: FileSystemWatcher rekursif; file script yang dibuat/diubah/di-rename langsung dibaca (sebelum sempat dihapus).
/// Isi disalin ke folder bukti di samping laporan dengan nama &lt;sha256-16&gt;_&lt;nama&gt;.txt (dedup per isi).
/// Batas: script yang dikirim executor langsung ke memori Roblox tanpa pernah ditulis ke disk TIDAK terlihat di sini.
/// </summary>
public sealed class ExecutorScriptCollector : IDisposable
{
    private const string Source = "ExecutorScripts";
    private static readonly TimeSpan[] RetryDelays = [TimeSpan.FromMilliseconds(150), TimeSpan.FromMilliseconds(400), TimeSpan.FromMilliseconds(1000)];

    private sealed record Root(string Path, ProcessIdentity? Actor, string? ActorImage);

    private readonly EventBus _bus;
    private readonly CheckerConfig _config;
    private readonly string? _vaultDir;
    private readonly Func<bool> _robloxRunning;
    private readonly HashSet<string> _extensions;
    private readonly List<Root> _roots = [];
    private readonly List<FileSystemWatcher> _watchers = [];
    private readonly Dictionary<string, string> _lastHashByPath = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _vaultByHash = new(StringComparer.Ordinal);
    private readonly HashSet<string> _inFlight = new(StringComparer.OrdinalIgnoreCase);
    private readonly Lock _lock = new();
    private long _vaultBytes;
    private bool _vaultProblemReported;
    private bool _limitReported;
    private bool _disposed;

    public ExecutorScriptCollector(EventBus bus, CheckerConfig config, string? vaultDir, Func<bool> robloxRunning)
    {
        _bus = bus;
        _config = config;
        _vaultDir = config.CaptureExecutorScripts ? vaultDir : null;
        _robloxRunning = robloxRunning;
        _extensions = new HashSet<string>(config.ExecutorScriptExtensions, StringComparer.OrdinalIgnoreCase);
    }

    public int Captured { get; private set; }
    public int RootCount { get { lock (_lock) return _roots.Count; } }
    public string? VaultDir => _vaultDir;

    /// <summary>Daftarkan folder executor. Return false kalau sudah terdaftar, tercakup folder lain, atau batas tercapai.</summary>
    public bool Register(string root, ProcessIdentity? actor, string? actorImage)
    {
        if (!_config.CaptureExecutorScripts) return false;
        root = Path.TrimEndingDirectorySeparator(root);
        Root r;
        lock (_lock)
        {
            if (_disposed || _roots.Any(x => IsUnderOrSame(root, x.Path))) return false;
            if (_roots.Count >= _config.ExecutorMaxRoots)
            {
                if (!_limitReported)
                {
                    _limitReported = true;
                    Publish(Coverage("executor_script_roots", $"batas ExecutorMaxRoots={_config.ExecutorMaxRoots} tercapai; folder {root} tidak dipantau"));
                }
                return false;
            }
            r = new Root(root, actor, actorImage);
            _roots.Add(r);
        }

        try
        {
            var w = new FileSystemWatcher(root)
            {
                IncludeSubdirectories = true,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                InternalBufferSize = 64 * 1024,
            };
            w.Created += (_, e) => Schedule(r, e.FullPath, "created");
            w.Changed += (_, e) => Schedule(r, e.FullPath, "changed");
            w.Renamed += (_, e) => Schedule(r, e.FullPath, "renamed", e.OldFullPath);
            w.Deleted += (_, e) => OnDeleted(r, e.FullPath);
            w.Error += (_, e) => Publish(new Observation
            {
                EventType = EventTypes.MonitoringGap, Source = Source, EventTime = DateTimeOffset.Now, Category = EventCategory.Coverage,
            }.With("reason", "FileSystemWatcher folder executor error/overflow; sebagian perubahan script mungkin terlewat")
             .With("root", root).With("exception", e.GetException()?.Message));
            w.EnableRaisingEvents = true;
            lock (_lock) _watchers.Add(w);
        }
        catch (Exception e) when (e is ArgumentException or IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            Publish(Coverage("executor_script_watch", $"{root}: {e.GetType().Name}: {e.Message}"));
        }

        Inventory(r);
        return true;
    }

    private void Inventory(Root r)
    {
        var files = 0;
        foreach (var file in EnumerateScripts(r.Path, _config.ExecutorScriptScanDepth))
        {
            if (++files > _config.ExecutorScriptMaxFiles)
            {
                Publish(Coverage("executor_script_inventory", $"{r.Path}: lebih dari {_config.ExecutorScriptMaxFiles} file script; sisanya tidak dicatat"));
                break;
            }
            Capture(r, file, "inventory", null);
        }
    }

    private IEnumerable<string> EnumerateScripts(string root, int maxDepth)
    {
        var stack = new Stack<(string Dir, int Depth)>();
        stack.Push((root, 0));
        while (stack.Count > 0)
        {
            var (dir, depth) = stack.Pop();
            string[] entries;
            try { entries = Directory.GetFiles(dir); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { continue; }
            foreach (var f in entries.Order(StringComparer.OrdinalIgnoreCase))
                if (IsScript(f)) yield return f;
            if (depth >= maxDepth) continue;
            string[] subs;
            try { subs = Directory.GetDirectories(dir); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { continue; }
            foreach (var s in subs.OrderDescending(StringComparer.OrdinalIgnoreCase))
            {
                // Folder runtime editor (Monaco/node_modules) berisi ribuan file .txt/.js pihak ketiga, bukan script pengguna.
                var name = Path.GetFileName(s);
                if (name.Equals("node_modules", StringComparison.OrdinalIgnoreCase) || name.StartsWith("monaco", StringComparison.OrdinalIgnoreCase)) continue;
                stack.Push((s, depth + 1));
            }
        }
    }

    private bool IsScript(string path) => _extensions.Contains(Path.GetExtension(path));

    private void Schedule(Root r, string path, string trigger, string? oldPath = null)
    {
        if (!IsScript(path) || IsInsideIgnored(r.Path, path)) return;
        lock (_lock)
        {
            if (_disposed || !_inFlight.Add(path)) return;
        }
        _ = Task.Run(async () =>
        {
            try
            {
                foreach (var delay in RetryDelays)
                {
                    await Task.Delay(delay).ConfigureAwait(false);
                    if (Capture(r, path, trigger, oldPath) != CaptureOutcome.Busy) return;
                }
                Publish(new Observation { EventType = EventTypes.CheckUnavailable, Source = Source, EventTime = DateTimeOffset.Now, Category = EventCategory.Coverage }
                    .With("check", "executor_script_read").With("path", path).With("reason", "file terus terkunci; isi tidak terbaca"));
            }
            finally
            {
                lock (_lock) _inFlight.Remove(path);
            }
        });
    }

    private static bool IsInsideIgnored(string root, string path)
    {
        var rel = Path.GetRelativePath(root, path);
        foreach (var part in rel.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar))
            if (part.Equals("node_modules", StringComparison.OrdinalIgnoreCase) || part.StartsWith("monaco", StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    private enum CaptureOutcome { Done, Skipped, Busy }

    private CaptureOutcome Capture(Root r, string path, string trigger, string? oldPath)
    {
        byte[] head;
        string sha;
        long size;
        DateTime mtime;
        var maxBytes = _config.ExecutorScriptMaxKiB * 1024;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists) return CaptureOutcome.Skipped;
            mtime = info.LastWriteTimeUtc;
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 16 * 1024);
            size = fs.Length;
            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buffer = new byte[16 * 1024];
            using var kept = new MemoryStream((int)Math.Min(size, maxBytes));
            int n;
            while ((n = fs.Read(buffer, 0, buffer.Length)) > 0)
            {
                hasher.AppendData(buffer, 0, n);
                var room = maxBytes - (int)kept.Length;
                if (room > 0) kept.Write(buffer, 0, Math.Min(room, n));
            }
            sha = Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant();
            head = kept.ToArray();
        }
        catch (IOException) { return CaptureOutcome.Busy; }
        catch (UnauthorizedAccessException e)
        {
            Publish(new Observation { EventType = EventTypes.CheckUnavailable, Source = Source, EventTime = DateTimeOffset.Now, Category = EventCategory.Coverage }
                .With("check", "executor_script_read").With("path", path).With("reason", e.Message));
            return CaptureOutcome.Skipped;
        }

        string? vault;
        bool duplicateContent;
        lock (_lock)
        {
            if (_lastHashByPath.TryGetValue(path, out var prev) && prev == sha) return CaptureOutcome.Skipped; // simpan ulang isi sama
            _lastHashByPath[path] = sha;
            duplicateContent = _vaultByHash.TryGetValue(sha, out vault);
            if (!duplicateContent)
            {
                vault = SaveToVault(path, sha, head);
                if (vault is not null) _vaultByHash[sha] = vault;
            }
            Captured++;
        }

        var rel = Path.GetRelativePath(r.Path, path);
        var o = new Observation
        {
            EventType = EventTypes.ExecutorScriptCaptured,
            Source = Source,
            EventTime = trigger == "inventory" ? DateTimeOffset.Now : new DateTimeOffset(mtime, TimeSpan.Zero).ToLocalTime(),
            Actor = r.Actor,
            ActorImage = r.ActorImage,
        };
        o.With("trigger", trigger).With("path", path).With("old_path", oldPath).With("executor_root", r.Path).With("relative", rel)
         .With("kind", KindOf(rel)).With("size", size.ToString(CultureInfo.InvariantCulture)).With("sha256", sha)
         .With("last_write", Time.Iso(new DateTimeOffset(mtime, TimeSpan.Zero)))
         .With("roblox_running", _robloxRunning() ? "yes" : "no")
         .With("copied", vault is null ? "no" : size > head.Length ? $"sebagian ({head.Length} dari {size} byte)" : "full")
         .With("vault_file", vault)
         .With("same_content_as_earlier", duplicateContent ? "yes" : null)
         .With("preview", Preview(head));
        Publish(o);
        return CaptureOutcome.Done;
    }

    private void OnDeleted(Root r, string path)
    {
        if (!IsScript(path)) return;
        string? lastSha;
        lock (_lock)
            if (!_lastHashByPath.Remove(path, out lastSha)) lastSha = null;
        var o = new Observation { EventType = EventTypes.ExecutorScriptDeleted, Source = Source, EventTime = DateTimeOffset.Now, Actor = r.Actor, ActorImage = r.ActorImage };
        o.With("path", path).With("executor_root", r.Path).With("kind", KindOf(Path.GetRelativePath(r.Path, path)))
         .With("last_sha256", lastSha).With("roblox_running", _robloxRunning() ? "yes" : "no")
         .With("note", lastSha is null ? "isi belum sempat terbaca sebelum dihapus" : "salinan isi terakhir ada di folder bukti");
        Publish(o);
    }

    /// <summary>Dipanggil di bawah _lock.</summary>
    private string? SaveToVault(string sourcePath, string sha, byte[] content)
    {
        if (_vaultDir is null) return null;
        if (_vaultBytes + content.Length > _config.ExecutorScriptVaultMaxMiB * 1024L * 1024L)
        {
            if (!_vaultProblemReported)
            {
                _vaultProblemReported = true;
                Publish(Coverage("executor_script_vault", $"batas ExecutorScriptVaultMaxMiB={_config.ExecutorScriptVaultMaxMiB} tercapai; script berikutnya hanya dicatat hash-nya"));
            }
            return null;
        }
        try
        {
            Directory.CreateDirectory(_vaultDir);
            var name = sha[..16] + "_" + SafeName(Path.GetFileName(sourcePath)) + ".txt";
            var target = Path.Combine(_vaultDir, name);
            using (var fs = new FileStream(target, FileMode.Create, FileAccess.Write, FileShare.Read))
                fs.Write(content);
            _vaultBytes += content.Length;
            return Path.Combine(Path.GetFileName(_vaultDir), name);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            if (!_vaultProblemReported)
            {
                _vaultProblemReported = true;
                Publish(Coverage("executor_script_vault", $"{_vaultDir}: {e.Message}; script hanya dicatat hash-nya"));
            }
            return null;
        }
    }

    /// <summary>Kategori dari nama folder pertama di bawah root executor. Tidak memakai nama executor.</summary>
    internal static string KindOf(string relative)
    {
        var parts = relative.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        foreach (var p in parts.Take(parts.Length - 1))
        {
            var l = p.ToLowerInvariant();
            if (l is "autoexec" or "autoexecute" or "autorun") return "autoexec";
            if (l is "workspace") return "workspace";
            if (l is "scripts" or "script" or "saved" or "savedscripts") return "scripts";
            if (l.StartsWith("tab", StringComparison.Ordinal)) return "editor_tab";
        }
        return "other";
    }

    internal static string Preview(byte[] content)
    {
        var text = Encoding.UTF8.GetString(content, 0, Math.Min(content.Length, 600));
        var sb = new StringBuilder(200);
        foreach (var ch in text)
        {
            if (sb.Length >= 200) { sb.Append('…'); break; }
            if (ch is '\r') continue;
            if (ch is '\n') { sb.Append(" ⏎ "); continue; }
            sb.Append(char.IsControl(ch) ? ' ' : ch);
        }
        return sb.ToString().Trim();
    }

    private static string SafeName(string name)
    {
        var sb = new StringBuilder(name.Length);
        foreach (var ch in name) sb.Append(char.IsLetterOrDigit(ch) || ch is '.' or '-' or '_' ? ch : '_');
        var s = sb.ToString();
        return s.Length > 60 ? s[..60] : s;
    }

    private static bool IsUnderOrSame(string path, string dir) =>
        string.Equals(path, dir, StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith(dir + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);

    private static Observation Coverage(string check, string reason) =>
        new Observation { EventType = EventTypes.CheckUnavailable, Source = Source, EventTime = DateTimeOffset.Now, Category = EventCategory.Coverage }
            .With("check", check).With("reason", reason);

    private void Publish(Observation o) => _bus.TryPublish(o);

    public void Dispose()
    {
        List<FileSystemWatcher> ws;
        lock (_lock)
        {
            _disposed = true;
            ws = [.. _watchers];
            _watchers.Clear();
        }
        foreach (var w in ws)
        {
            w.EnableRaisingEvents = false;
            w.Dispose();
        }
    }
}
