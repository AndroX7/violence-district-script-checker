using System.Globalization;
using System.Security.Cryptography;
using RobloxChecker.Core.Analysis;
using RobloxChecker.Core.Config;
using RobloxChecker.Core.Files;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Pipeline;

namespace RobloxChecker.Core.Session;

/// <summary>
/// Pemeriksaan lingkungan yang tidak bergantung pada proses executor yang masih berjalan:
///   - ROBLOX_DIR_FOREIGN_BINARY   DLL/EXE di folder versi Roblox yang tidak ditandatangani Roblox/Microsoft (DLL proxy, loader)
///   - EXECUTOR_FOLDER_FOUND       folder berpola executor di folder pengguna, walau programnya sudah ditutup
///   - SUSPICIOUS_DRIVER / DRIVER_CHANGE_DURING_SESSION   driver kernel di luar %WINDIR% yang unsigned, di folder pengguna/Temp,
///                                 filenya hilang, atau cocok indikator sha256 (mis. daftar driver rentan)
///   - CODE_INTEGRITY_STATUS       test-signing, debug kernel, Code Integrity mati
///   - HISTORICAL_EXECUTION        jejak eksekusi Windows untuk exe di folder pengguna yang unsigned/ter-pack/terhapus
///   - named pipe baru selama sesi (nama saja; dicocokkan ke indikator pipe_name)
/// Semua read-only. Tidak ada nama executor yang dipakai.
/// </summary>
public sealed class EnvironmentScanner
{
    private const string Source = "Environment";
    private const int MaxForeignPerDir = 50;
    private const int MaxFolderDirs = 20_000;
    private const int MaxPipeNames = 30;

    private readonly EventBus _bus;
    private readonly ISignatureVerifier _signatures;
    private readonly ProvenanceInspector _provenance;
    private readonly IndicatorSet _indicators;
    private readonly CheckerConfig _cfg;
    private readonly ExecutorScriptCollector? _scripts;
    private readonly RobloxMatcher _matcher;
    private readonly IDriverSource? _drivers;
    private readonly IExecutionHistorySource? _history;
    private readonly IPipeSource? _pipes;
    private readonly string? _selfImage;
    private readonly Func<bool> _robloxRunning;
    private readonly string _windowsDir;
    private readonly Lock _lock = new();
    private readonly HashSet<string> _inventoried = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, DriverInfo>? _driverBaseline;
    private HashSet<string>? _pipeBaseline;
    private readonly List<string> _newPipes = [];
    private readonly HashSet<string> _unavailable = new(StringComparer.Ordinal);

    public EnvironmentScanner(EventBus bus, ISignatureVerifier signatures, IndicatorSet indicators, CheckerConfig cfg,
        ExecutorScriptCollector? scripts, RobloxMatcher matcher, IDriverSource? drivers, IExecutionHistorySource? history,
        IPipeSource? pipes, string? selfImage, Func<bool> robloxRunning, string? windowsDir = null)
    {
        _bus = bus;
        _signatures = signatures;
        _provenance = new ProvenanceInspector(signatures);
        _indicators = indicators;
        _cfg = cfg;
        _scripts = scripts;
        _matcher = matcher;
        _drivers = drivers;
        _history = history;
        _pipes = pipes;
        _selfImage = selfImage;
        _robloxRunning = robloxRunning;
        _windowsDir = windowsDir ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows);
    }

    public int ForeignBinaries { get; private set; }
    public int ExecutorFoldersFound { get; private set; }
    public int FolderDirsScanned { get; private set; }
    public int DriversActive { get; private set; }
    public int DriversFlagged { get; private set; }
    public int DriverChanges { get; private set; }
    public int HistoryEntriesRead { get; private set; }
    public int HistoryEntriesReported { get; private set; }
    public int PipeIndicatorMatches { get; private set; }
    public IReadOnlyList<string> NewPipesWhileRoblox
    {
        get { lock (_lock) return _newPipes.ToList(); }
    }

    // ---------------- Folder versi Roblox ----------------

    /// <summary>Sekali per folder versi. Hanya file .dll/.exe/.asi di level teratas (tempat DLL proxy harus berada).</summary>
    public void InventoryRobloxDir(DateTimeOffset now, string dir)
    {
        lock (_lock)
            if (!_inventoried.Add(dir)) return;
        if (!_signatures.IsAvailable)
        {
            Unavailable(now, "roblox_dir_inventory", "verifikasi tanda tangan tidak tersedia di platform ini", null);
            return;
        }
        string[] files;
        try { files = Directory.GetFiles(dir); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Unavailable(now, "roblox_dir_inventory", e.Message, "Directory.GetFiles");
            return;
        }
        var reported = 0;
        foreach (var f in files.Order(StringComparer.OrdinalIgnoreCase))
        {
            var ext = Path.GetExtension(f).ToLowerInvariant();
            if (ext is not (".dll" or ".exe" or ".asi")) continue;
            var p = _provenance.Inspect(f);
            if (IsTrustedVendor(p.Signature)) continue;
            if (++reported > MaxForeignPerDir) break;
            ForeignBinaries++;
            var o = new Observation
            {
                EventType = EventTypes.RobloxDirForeignBinary,
                Source = Source,
                EventTime = now,
                HashPath = f,
                HashPurpose = HashPurpose.Indicator,
            };
            o.With("path", f).With("version_dir", Path.GetFileName(dir));
            p.AddTo(o);
            o.With("note", "file ini tidak ditandatangani Roblox Corporation/Microsoft. Roblox memuat DLL dari foldernya sendiri lebih dulu (DLL proxy)");
            Publish(o);
        }
    }

    private static bool IsTrustedVendor(SignatureInfo? sig) =>
        sig is { } s && s.Status.StartsWith("Valid", StringComparison.OrdinalIgnoreCase) && s.Signer is { } signer &&
        (signer.Contains("Roblox Corporation", StringComparison.OrdinalIgnoreCase) || signer.Contains("Microsoft", StringComparison.OrdinalIgnoreCase));

    // ---------------- Folder executor di folder pengguna ----------------

    /// <summary>Hanya nama folder yang dibaca (sampai Depth tingkat). Folder yang cocok didaftarkan ke pengumpul script.</summary>
    public void ScanUserFolders(DateTimeOffset now, IReadOnlyList<(string Path, int Depth)> roots, CancellationToken ct = default)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var queue = new Queue<(string Dir, int Depth)>();
        foreach (var (path, depth) in roots)
            if (Directory.Exists(path)) queue.Enqueue((Path.TrimEndingDirectorySeparator(path), depth));
        while (queue.Count > 0 && FolderDirsScanned < MaxFolderDirs && !ct.IsCancellationRequested)
        {
            var (dir, depth) = queue.Dequeue();
            if (!seen.Add(dir)) continue;
            FolderDirsScanned++;
            if (IsUnder(dir, _windowsDir)) continue;
            if (ExecutorSignalScanner.MatchDirectory(dir) is { } match)
            {
                ExecutorFoldersFound++;
                var o = new Observation { EventType = EventTypes.ExecutorFolderFound, Source = Source, EventTime = now };
                o.With("executor_root", match.Root).With("markers", string.Join(", ", match.Markers))
                 .With("last_activity", LastActivity(match.Root) is { } t ? Time.Iso(t) : null)
                 .With("note", "folder berpola executor ditemukan walau programnya tidak berjalan. Terpasang ≠ dipakai; " +
                               "isi script dicatat terpisah (EXECUTOR_SCRIPT_CAPTURED)");
                Publish(o);
                _scripts?.Register(match.Root, null, null);
                continue;   // tidak turun ke dalam folder executor
            }
            if (depth <= 0) continue;
            try
            {
                foreach (var sub in Directory.EnumerateDirectories(dir))
                {
                    var attr = File.GetAttributes(sub);
                    if ((attr & FileAttributes.ReparsePoint) != 0) continue;   // junction/symlink: hindari loop
                    queue.Enqueue((sub, depth - 1));
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
    }

    /// <summary>Waktu tulis terbaru di subfolder autoexec/workspace/scripts (tingkat pertama saja).</summary>
    private static DateTimeOffset? LastActivity(string root)
    {
        DateTimeOffset? newest = null;
        foreach (var name in new[] { "autoexec", "autoexecute", "autorun", "workspace", "scripts" })
        {
            var d = Path.Combine(root, name);
            try
            {
                if (!Directory.Exists(d)) continue;
                var t = Directory.GetLastWriteTime(d);
                foreach (var f in Directory.EnumerateFiles(d).Take(500))
                {
                    var ft = File.GetLastWriteTime(f);
                    if (ft > t) t = ft;
                }
                if (newest is null || t > newest) newest = t;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
        return newest;
    }

    // ---------------- Driver & Code Integrity ----------------

    /// <summary>Panggilan pertama = inventaris (hanya yang mencurigakan dilaporkan); berikutnya = perubahan selama sesi.</summary>
    public void ScanDrivers(DateTimeOffset now)
    {
        if (_drivers is null) return;
        var r = _drivers.ActiveDrivers();
        if (r.Status != ProbeStatus.Ok || r.Value is null)
        {
            Unavailable(now, "drivers", r.Detail, r.Api, r.ErrorCode);
            return;
        }
        var current = new Dictionary<string, DriverInfo>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in r.Value) current[d.Name] = d;
        DriversActive = current.Count;

        if (_driverBaseline is null)
        {
            _driverBaseline = current;
            foreach (var d in current.Values.OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase))
            {
                var (reasons, prov, match) = EvaluateDriver(d);
                if (reasons.Count == 0 && match is null) continue;
                DriversFlagged++;
                Publish(DriverObservation(EventTypes.SuspiciousDriver, now, d, reasons, prov, match)
                    .With("note", "driver aktif saat checker mulai. Driver pihak ketiga sah (RGB, VPN, anti-cheat, alat OC) juga bisa terkena; tinjau asal driver"));
            }
            return;
        }

        foreach (var d in current.Values.Where(d => !_driverBaseline.ContainsKey(d.Name)))
        {
            DriverChanges++;
            var (reasons, prov, match) = EvaluateDriver(d);
            if (reasons.Count > 0 || match is not null) DriversFlagged++;
            Publish(DriverObservation(EventTypes.DriverChangeDuringSession, now, d, reasons, prov, match)
                .With("change", "loaded").With("suspicious", reasons.Count > 0 || match is not null ? "yes" : "no")
                .With("roblox_running", _robloxRunning() ? "yes" : "no"));
        }
        foreach (var d in _driverBaseline.Values.Where(d => !current.ContainsKey(d.Name)))
        {
            DriverChanges++;
            Publish(new Observation { EventType = EventTypes.DriverChangeDuringSession, Source = Source, EventTime = now }
                .With("change", "unloaded").With("driver", d.Name).With("path", d.ImagePath).With("suspicious", "no")
                .With("roblox_running", _robloxRunning() ? "yes" : "no")
                .With("note", "driver berhenti selama sesi. Loader driver rentan biasanya memuat lalu menghapus driver dalam hitungan detik"));
        }
        _driverBaseline = current;
    }

    private (List<string> Reasons, Provenance? Prov, IndicatorMatch? Match) EvaluateDriver(DriverInfo d)
    {
        var reasons = new List<string>(3);
        if (d.ImagePath is null || !File.Exists(d.ImagePath))
        {
            reasons.Add("file driver tidak ditemukan di disk");
            return (reasons, null, null);
        }
        var inWindows = IsUnder(d.ImagePath, _windowsDir);
        if (ExecutorSignalScanner.IsUserWritableLocation(d.ImagePath)) reasons.Add("driver dimuat dari folder pengguna/Temp");
        Provenance? prov = null;
        // Driver bawaan di %WINDIR% umumnya bertanda tangan katalog, yang tidak dicek di sini (hanya tanda tangan embedded).
        if (!inWindows)
        {
            prov = _provenance.Inspect(d.ImagePath);
            if (prov.Unsigned) reasons.Add($"tanda tangan: {prov.Signature!.Status}");
        }
        IndicatorMatch? match = null;
        if (_indicators.Count > 0 && Sha256(d.ImagePath) is { } sha && _indicators.MatchSha256(sha) is { } m) match = m;
        return (reasons, prov, match);
    }

    private Observation DriverObservation(string type, DateTimeOffset now, DriverInfo d, List<string> reasons, Provenance? prov, IndicatorMatch? match)
    {
        var o = new Observation { EventType = type, Source = Source, EventTime = now };
        o.With("driver", d.Name).With("path", d.ImagePath).With("reasons", reasons.Count > 0 ? string.Join("; ", reasons) : null);
        prov?.AddTo(o);
        if (match is not null) o.With("sha256", Sha256(d.ImagePath!)).With("indicator", match.Describe());
        return o;
    }

    // CODEINTEGRITY_OPTION_*: ENABLED 0x1, TESTSIGN 0x2, DEBUGMODE_ENABLED 0x80, HVCI_KMCI_ENABLED 0x400
    public void CheckCodeIntegrity(DateTimeOffset now)
    {
        if (_drivers is null) return;
        var r = _drivers.CodeIntegrityOptions();
        if (r.Status != ProbeStatus.Ok)
        {
            Unavailable(now, "code_integrity", r.Detail, r.Api, r.ErrorCode);
            return;
        }
        Publish(CodeIntegrityObservation(now, r.Value));
    }

    private static readonly string[] RobloxDomains = ["roblox.com", "rbxcdn.com", "rbx.com", "robloxlabs.com", "roblox.cn", "rbxinfra.com"];
    private const int MaxHostsEntries = 20;

    /// <summary>
    /// File hosts: entri yang mengarahkan domain Roblox ke alamat lain (termasuk 0.0.0.0 = blokir). Dipakai untuk menahan
    /// update Roblox atau memutus endpoint. File tidak ada = normal, tidak dicatat. Entri lain di file tidak dicatat.
    /// </summary>
    public void CheckHostsFile(DateTimeOffset now, string? path)
    {
        if (string.IsNullOrEmpty(path) || !File.Exists(path)) return;
        string[] lines;
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length > 4 * 1024 * 1024) { Unavailable(now, "hosts_file", "file hosts lebih dari 4 MiB", "ReadFile"); return; }
            using var reader = new StreamReader(fs);
            lines = reader.ReadToEnd().Split('\n');
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Unavailable(now, "hosts_file", e.Message, "ReadFile");
            return;
        }
        if (HostsObservation(now, lines) is { } o) Publish(o.With("path", path));
    }

    /// <summary>Null kalau tidak ada entri untuk domain Roblox.</summary>
    public static Observation? HostsObservation(DateTimeOffset now, IEnumerable<string> lines)
    {
        var entries = new List<string>();
        var total = 0;
        foreach (var raw in lines)
        {
            var hash = raw.IndexOf('#');
            var parts = (hash >= 0 ? raw[..hash] : raw).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) continue;
            foreach (var host in parts.Skip(1))
            {
                var h = host.TrimEnd('.').ToLowerInvariant();
                if (!RobloxDomains.Any(d => h == d || h.EndsWith("." + d, StringComparison.Ordinal))) continue;
                total++;
                if (entries.Count < MaxHostsEntries) entries.Add($"{h} → {parts[0]}");
            }
        }
        if (total == 0) return null;
        var o = new Observation { EventType = EventTypes.HostsRobloxEntry, Source = Source, EventTime = now, Category = EventCategory.Observation };
        return o.With("entries", string.Join("; ", entries) + (total > entries.Count ? $" (+{total - entries.Count} lagi)" : ""))
                .With("count", total.ToString(CultureInfo.InvariantCulture))
                .With("note", "0.0.0.0/127.x = domain diblokir; alamat lain = domain dialihkan");
    }

    /// <summary>Status Secure Boot hanya sebagai konteks (INFO); tanpa Secure Boot, bootkit/driver cheat lebih mudah dimuat.</summary>
    public void CheckSecureBoot(DateTimeOffset now)
    {
        if (_drivers is null) return;
        var r = _drivers.SecureBootState();
        if (r.Status is not (ProbeStatus.Ok or ProbeStatus.NotFound))
        {
            Unavailable(now, "secure_boot", r.Detail, r.Api, r.ErrorCode);
            return;
        }
        Publish(SecureBootObservation(now, r.Status == ProbeStatus.Ok ? r.Value : null));
    }

    public static Observation SecureBootObservation(DateTimeOffset now, uint? state)
    {
        var o = new Observation { EventType = EventTypes.SecureBootStatus, Source = Source, EventTime = now, Category = EventCategory.Observation };
        o.With("secure_boot", state switch { null => "unsupported", 0 => "off", _ => "on" })
         .With("note", state switch
         {
             null => "firmware BIOS legacy / Secure Boot tidak tersedia; umum di PC lama",
             0 => "Secure Boot mati; umum di PC rakitan/dual-boot, tapi juga memudahkan driver/bootkit cheat",
             _ => null,
         });
        return o;
    }

    public static Observation CodeIntegrityObservation(DateTimeOffset now, uint options)
    {
        var concerns = new List<string>(3);
        if ((options & 0x1) == 0) concerns.Add("Code Integrity tidak aktif");
        if ((options & 0x2) != 0) concerns.Add("test-signing aktif (driver tanpa tanda tangan resmi bisa dimuat)");
        if ((options & 0x80) != 0) concerns.Add("debug kernel aktif");
        var o = new Observation { EventType = EventTypes.CodeIntegrityStatus, Source = Source, EventTime = now, Category = EventCategory.Observation };
        o.With("options", "0x" + options.ToString("X", CultureInfo.InvariantCulture))
         .With("code_integrity", (options & 0x1) != 0 ? "on" : "off")
         .With("test_signing", (options & 0x2) != 0 ? "on" : "off")
         .With("kernel_debug", (options & 0x80) != 0 ? "on" : "off")
         .With("hvci", (options & 0x400) != 0 ? "on" : "off")
         .With("concern", concerns.Count > 0 ? string.Join("; ", concerns) : null);
        return o;
    }

    // ---------------- Riwayat eksekusi ----------------

    /// <summary>
    /// Filter privasi: hanya exe di Downloads/AppData/Temp/Desktop, dalam rentang lookback (bila waktunya diketahui), dan yang
    /// unsigned, ter-pack, terhapus, atau berada di folder berpola executor. Exe lain tidak dicatat sama sekali.
    /// </summary>
    public void ScanExecutionHistory(DateTimeOffset now, CancellationToken ct = default)
    {
        if (_history is null) return;
        var merged = new Dictionary<string, (DateTimeOffset? LastRun, SortedSet<string> Sources, int? Runs)>(StringComparer.OrdinalIgnoreCase);
        foreach (var src in _history.Read())
        {
            var r = src.Result;
            if (r.Status != ProbeStatus.Ok || r.Value is null)
            {
                Unavailable(now, "execution_history:" + src.Source, r.Detail, r.Api, r.ErrorCode);
                continue;
            }
            foreach (var e in r.Value)
            {
                HistoryEntriesRead++;
                if (!merged.TryGetValue(e.Path, out var m)) m = (null, new SortedSet<string>(StringComparer.Ordinal), null);
                var last = m.LastRun is null || e.LastRun > m.LastRun ? e.LastRun ?? m.LastRun : m.LastRun;
                m.Sources.Add(e.Source);
                merged[e.Path] = (last, m.Sources, e.RunCount is { } rc ? Math.Max(rc, m.Runs ?? 0) : m.Runs);
            }
        }

        var cutoff = now - TimeSpan.FromHours(_cfg.HistoricalLookbackHours);
        foreach (var (path, (lastRun, sources, runs)) in merged.OrderByDescending(kv => kv.Value.LastRun ?? DateTimeOffset.MinValue))
        {
            if (ct.IsCancellationRequested || HistoryEntriesReported >= _cfg.HistoricalMaxKept) break;
            if (!path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || !ExecutorSignalScanner.IsUserWritableLocation(path)) continue;
            if (_selfImage is not null && string.Equals(path, _selfImage, StringComparison.OrdinalIgnoreCase)) continue;
            if (_matcher.IsRobloxName(Path.GetFileName(path))) continue;
            var recent = lastRun is { } t && t >= cutoff;
            if (lastRun is not null && !recent) continue;

            var prov = _provenance.Inspect(path);
            var folder = prov.Exists ? ExecutorSignalScanner.MatchExecutorFolder(path) : null;
            string? level = null;
            if (folder is not null || prov.Exists && prov.Unsigned && prov.Packed) level = "review";
            else if (recent && (!prov.Exists || prov.Suspicious)) level = "info";
            if (level is null) continue;

            HistoryEntriesReported++;
            var o = new Observation
            {
                EventType = EventTypes.HistoricalExecution,
                Source = "HISTORICAL:" + string.Join("+", sources),
                EventTime = lastRun ?? now,
                Origin = EventOrigin.Historical,
                HashPath = prov.Exists ? path : null,
                HashPurpose = prov.Exists ? HashPurpose.Indicator : HashPurpose.None,
            };
            o.With("scope", "execution_history").With("path", path).With("last_run", lastRun is { } lr ? Time.Iso(lr) : "tidak tercatat di sumber ini")
             .With("run_count", runs?.ToString(CultureInfo.InvariantCulture)).With("sources", string.Join(", ", sources))
             .With("level", level).With("executor_root", folder?.Root).With("markers", folder is null ? null : string.Join(", ", folder.Markers));
            prov.AddTo(o);
            o.With("note", prov.Exists ? "program pernah dijalankan; tidak berarti dipakai untuk cheat" : "file sudah dihapus setelah dijalankan");
            Publish(o);
        }
    }

    // ---------------- Named pipe ----------------

    /// <summary>
    /// Panggilan pertama = baseline. Berikutnya: pipe baru dicocokkan ke indikator pipe_name; sisanya hanya dicatat namanya di ringkasan.
    /// Return: nama pipe yang baru muncul sejak panggilan sebelumnya (untuk dikaitkan dengan proses baru, lihat PipeAttributor).
    /// </summary>
    public IReadOnlyList<string> ScanPipes(DateTimeOffset now)
    {
        if (_pipes is null) return [];
        var r = _pipes.Snapshot();
        if (r.Status != ProbeStatus.Ok || r.Value is null)
        {
            Unavailable(now, "named_pipes", r.Detail, r.Api, r.ErrorCode);
            return [];
        }
        if (_pipeBaseline is null)
        {
            _pipeBaseline = new HashSet<string>(r.Value, StringComparer.OrdinalIgnoreCase);
            return [];
        }
        var roblox = _robloxRunning();
        var fresh = new List<string>();
        foreach (var name in r.Value)
        {
            if (!_pipeBaseline.Add(name)) continue;
            fresh.Add(name);
            if (_indicators.MatchPipe(name) is not null)
            {
                PipeIndicatorMatches++;
                Publish(new Observation { EventType = EventTypes.PipeCreated, Source = "PipeSnapshot", EventTime = now }
                    .With("pipe_name", name).With("roblox_running", roblox ? "yes" : "no")
                    .With("note", "dari daftar named pipe (tanpa Sysmon); pemilik pipe tidak diketahui dan pipe tidak dibuka"));
            }
            else if (roblox)
            {
                lock (_lock)
                    if (_newPipes.Count < MaxPipeNames) _newPipes.Add(name);
            }
        }
        return fresh;
    }

    // ---------------- util ----------------

    private void Unavailable(DateTimeOffset now, string check, string? reason, string? api, int? code = null)
    {
        lock (_lock)
            if (!_unavailable.Add(check)) return;
        Publish(new Observation { EventType = EventTypes.CheckUnavailable, Source = Source, EventTime = now, Category = EventCategory.Coverage }
            .With("check", check).With("api", api).With("win32_error", code?.ToString(CultureInfo.InvariantCulture)).With("reason", reason));
    }

    private static string? Sha256(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 128 * 1024);
            return Convert.ToHexString(SHA256.HashData(fs));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
    }

    private static bool IsUnder(string path, string? dir) =>
        !string.IsNullOrEmpty(dir) && path.StartsWith(dir.TrimEnd('\\', '/') + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);

    private void Publish(Observation o) => _bus.TryPublish(o);
}
