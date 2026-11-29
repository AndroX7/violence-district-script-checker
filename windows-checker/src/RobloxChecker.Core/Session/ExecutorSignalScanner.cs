using System.Globalization;
using RobloxChecker.Core.Analysis;
using RobloxChecker.Core.Config;
using RobloxChecker.Core.Files;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Pipeline;

namespace RobloxChecker.Core.Session;

/// <summary>
/// Sinyal perilaku executor yang tetap terbaca tanpa admin dan tanpa Sysmon. Tidak memakai daftar nama executor.
///   A  LOCAL_IPC_TO_ROBLOX     Roblox terhubung lewat TCP loopback ke proses lain (GetExtendedTcpTable, PID pemilik).
///   B  EXECUTOR_FOLDER_PATTERN proses berjalan dari folder yang berisi subfolder autoexec + workspace (atau editor Monaco).
///                              Hanya nama subfolder yang dicek; isi baru dibaca oleh ExecutorScriptCollector setelah pola cocok.
///   C  UNSIGNED_USER_PROCESS   proses baru saat Roblox berjalan, tidak bertanda tangan valid, dari Downloads/AppData/Temp. INFO saja.
///                              Juga untuk pemilik handle memori ke Roblox (sinyal H), kapan pun proses itu mulai.
///   H  PROCESS_HANDLE_TO_ROBLOX proses lain memegang handle ke Roblox dengan VM_READ/VM_WRITE/VM_OPERATION/CREATE_THREAD
///                              (tabel handle Windows). Menangkap executor external yang tidak inject dan tidak memakai localhost.
/// Proses yang tidak kena sinyal apa pun tidak dicatat.
/// </summary>
public sealed class ExecutorSignalScanner
{
    private const string Source = "ExecutorSignals";
    private const int MaxCache = 4096;

    private readonly IProcessInspector _inspector;
    private readonly IConnectionSource? _connections;
    private readonly IHandleSource? _handles;
    private readonly ISignatureVerifier _signatures;
    private readonly RobloxMatcher _matcher;
    private readonly EventBus _bus;
    private readonly ExecutorScriptCollector? _scripts;
    private readonly int _selfPid;
    private readonly string _windowsDir;
    private readonly Dictionary<int, string> _folderChecked = new();
    private readonly HashSet<string> _ipcReported = new(StringComparer.Ordinal);
    private readonly HashSet<int> _initialPids = [];
    private readonly HashSet<string> _unsignedChecked = new(StringComparer.Ordinal);
    private readonly HashSet<string> _handleReported = new(StringComparer.Ordinal);
    private readonly HashSet<int> _unresolvedReported = [];
    private bool _initialized;
    private bool _tcpUnavailableReported;
    private bool _handlesUnavailableReported;
    private bool _signatureUnavailableReported;

    public ExecutorSignalScanner(IProcessInspector inspector, IConnectionSource? connections, ISignatureVerifier signatures,
        RobloxMatcher matcher, EventBus bus, ExecutorScriptCollector? scripts, int selfPid, IHandleSource? handles = null)
    {
        _inspector = inspector;
        _connections = connections;
        _handles = handles;
        _signatures = signatures;
        _matcher = matcher;
        _bus = bus;
        _scripts = scripts;
        _selfPid = selfPid;
        _windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
    }

    public int FolderMatches { get; private set; }
    public int IpcMatches { get; private set; }
    public int UnsignedMatches { get; private set; }
    public int TcpSnapshotsOk { get; private set; }
    public int TcpSnapshotsFailed { get; private set; }
    public int HandleMatches { get; private set; }
    public int HandleScansOk { get; private set; }
    public int HandleScansFailed { get; private set; }
    public string? HandleMethod { get; private set; }

    public void Scan(DateTimeOffset now, IReadOnlyList<RawProcess> snapshot, IReadOnlyDictionary<int, (ProcessIdentity Identity, string? Image)> roblox)
    {
        if (!_initialized)
        {
            foreach (var p in snapshot) _initialPids.Add(p.Pid);
            _initialized = true;
        }
        var byPid = new Dictionary<int, RawProcess>(snapshot.Count);
        foreach (var p in snapshot) byPid[p.Pid] = p;
        foreach (var pid in _folderChecked.Keys.Where(pid => !byPid.ContainsKey(pid)).ToList()) _folderChecked.Remove(pid);

        foreach (var p in snapshot)
        {
            if (p.Pid is 0 or 4 || p.Pid == _selfPid || _matcher.IsRobloxName(p.ExeName)) continue;
            var firstLook = !_folderChecked.TryGetValue(p.Pid, out var known) || !string.Equals(known, p.ExeName, StringComparison.OrdinalIgnoreCase);
            var newWhileRoblox = roblox.Count > 0 && !_initialPids.Contains(p.Pid);
            if (!firstLook) continue;
            if (_folderChecked.Count < MaxCache) _folderChecked[p.Pid] = p.ExeName;

            var details = _inspector.GetDetails(p.Pid);
            var path = details.Value?.ImagePath;
            if (path is null || IsUnder(path, _windowsDir)) continue;
            var identity = new ProcessIdentity(p.Pid, details.Value?.StartTime);

            if (MatchExecutorFolder(path) is { } match)
            {
                FolderMatches++;
                var o = Signal(EventTypes.ExecutorFolderPattern, now, identity, path);
                o.With("executor_root", match.Root).With("markers", string.Join(", ", match.Markers)).With("name", p.ExeName)
                 .With("roblox_running", roblox.Count > 0 ? "yes" : "no")
                 .With("note", "hanya nama subfolder yang dicek untuk pola; file script di folder ini dicatat terpisah (EXECUTOR_SCRIPT_CAPTURED)");
                Publish(o);
                _scripts?.Register(match.Root, identity, path);
            }

            if (newWhileRoblox && IsUserWritableLocation(path)) CheckUnsigned(now, identity, path, p.ExeName);
        }

        if (roblox.Count > 0)
        {
            ScanLoopback(now, roblox, byPid);
            ScanHandles(now, roblox, byPid);
        }
    }

    private void ScanHandles(DateTimeOffset now, IReadOnlyDictionary<int, (ProcessIdentity Identity, string? Image)> roblox, Dictionary<int, RawProcess> byPid)
    {
        if (_handles is null) return;
        var result = _handles.FindProcessHandles(roblox.Keys.ToList(), RuleEngine.MemoryAccessMask);
        if (result.Status != ProbeStatus.Ok || result.Value is null)
        {
            HandleScansFailed++;
            if (!_handlesUnavailableReported)
            {
                _handlesUnavailableReported = true;
                Publish(new Observation { EventType = EventTypes.CheckUnavailable, Source = Source, EventTime = now, Category = EventCategory.Coverage }
                    .With("check", "process_handles").With("api", result.Api ?? "NtQuerySystemInformation(SystemExtendedHandleInformation)")
                    .With("status", result.Status.ToString())
                    .With("win32_error", result.ErrorCode?.ToString(CultureInfo.InvariantCulture)).With("reason", result.Detail));
            }
            return;
        }
        HandleScansOk++;
        HandleMethod = result.Value.Method;

        foreach (var h in result.Value.Handles)
        {
            if (h.OwnerPid is 0 or 4 || h.OwnerPid == _selfPid || roblox.ContainsKey(h.OwnerPid) || !roblox.TryGetValue(h.TargetPid, out var target)) continue;
            var name = byPid.GetValueOrDefault(h.OwnerPid)?.ExeName;
            if (name is not null && _matcher.IsRobloxName(name)) continue;
            var key = $"{h.OwnerPid}|{name}|{h.TargetPid}|{h.GrantedAccess:X}";
            if (_handleReported.Count >= MaxCache || !_handleReported.Add(key)) continue;

            var details = _inspector.GetDetails(h.OwnerPid);
            var image = details.Value?.ImagePath;
            if (image is not null && (_matcher.IsRobloxImage(image) || IsSystemImage(image))) continue;
            var actor = new ProcessIdentity(h.OwnerPid, details.Value?.StartTime);
            var sig = image is not null && _signatures.IsAvailable ? _signatures.Verify(image) : null;

            HandleMatches++;
            var o = new Observation
            {
                EventType = EventTypes.ProcessHandleToRoblox,
                Source = Source,
                EventTime = now,
                Subject = target.Identity,
                SubjectImage = target.Image,
                Actor = actor,
                ActorImage = image,
                HashPath = image,
                HashPurpose = image is null ? HashPurpose.None : HashPurpose.ProcessImage,
            };
            o.With("actor_name", name)
             .With("granted_access", "0x" + h.GrantedAccess.ToString("X", CultureInfo.InvariantCulture))
             .With("rights", RuleEngine.AccessNames(h.GrantedAccess))
             .With("signature", sig?.Status).With("signer", sig?.Signer)
             .With("method", result.Value.Method)
             .With("actor_details", details.Status == ProbeStatus.Ok ? null : details.Detail)
             .With("note", "dari tabel handle Windows (tanpa Sysmon); memori Roblox tidak dibaca checker. Handle ada ≠ memori pasti diubah");
            Publish(o);

            if (image is not null && sig is not null && !sig.Status.StartsWith("Valid", StringComparison.OrdinalIgnoreCase) && _unsignedChecked.Add(actor.Key))
                PublishUnsigned(now, actor, image, name ?? Path.GetFileName(image), sig, "pemilik handle memori ke Roblox (lihat PROCESS_HANDLE_TO_ROBLOX); unsigned saja bukan bukti");
        }

        foreach (var pid in result.Value.UnresolvedOwners)
        {
            if (pid is 0 or 4 || pid == _selfPid || roblox.ContainsKey(pid) || _unresolvedReported.Count >= 64 || !_unresolvedReported.Add(pid)) continue;
            var name = byPid.GetValueOrDefault(pid)?.ExeName;
            var image = _inspector.GetDetails(pid).Value?.ImagePath;
            if (image is not null && IsSystemImage(image) || name is not null && _matcher.IsRobloxName(name)) continue;
            Publish(new Observation { EventType = EventTypes.CheckUnavailable, Source = Source, EventTime = now, Category = EventCategory.Coverage }
                .With("check", "process_handles_owner").With("pid", pid.ToString(CultureInfo.InvariantCulture)).With("name", name).With("image", image)
                .With("api", "OpenProcess(PROCESS_DUP_HANDLE)")
                .With("reason", "proses ini memegang handle proses berhak memori tapi targetnya tidak bisa diperiksa (biasanya proses elevated " +
                                "saat checker bukan Administrator). Jalankan checker sebagai Administrator untuk cakupan ini"));
        }
    }

    /// <summary>Proses sistem Windows (csrss, lsass, svchost, ...). Folder Temp di bawah Windows tidak dianggap sistem.</summary>
    private bool IsSystemImage(string path) =>
        IsUnder(path, _windowsDir) && !path.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase);

    private void CheckUnsigned(DateTimeOffset now, ProcessIdentity identity, string path, string exeName)
    {
        if (!_signatures.IsAvailable)
        {
            if (_signatureUnavailableReported) return;
            _signatureUnavailableReported = true;
            Publish(new Observation { EventType = EventTypes.CheckUnavailable, Source = Source, EventTime = now, Category = EventCategory.Coverage }
                .With("check", "unsigned_user_process").With("reason", "verifikasi tanda tangan tidak tersedia di platform ini"));
            return;
        }
        if (_unsignedChecked.Count > MaxCache || !_unsignedChecked.Add(identity.Key)) return;
        var sig = _signatures.Verify(path);
        if (sig.Status.StartsWith("Valid", StringComparison.OrdinalIgnoreCase)) return;
        PublishUnsigned(now, identity, path, exeName, sig, "proses muncul setelah checker mulai, saat Roblox berjalan; lokasi/unsigned saja bukan bukti");
    }

    private void PublishUnsigned(DateTimeOffset now, ProcessIdentity identity, string path, string exeName, SignatureInfo sig, string note)
    {
        UnsignedMatches++;
        var o = Signal(EventTypes.UnsignedUserProcess, now, identity, path);
        o.With("name", exeName).With("signature", sig.Status).With("signer", sig.Signer)
         .With("started", identity.StartTime is { } s ? Time.Iso(s) : null)
         .With("note", note);
        Publish(o);
    }

    private void ScanLoopback(DateTimeOffset now, IReadOnlyDictionary<int, (ProcessIdentity Identity, string? Image)> roblox, Dictionary<int, RawProcess> byPid)
    {
        if (_connections is null) return;
        var result = _connections.SnapshotTcp();
        if (result.Status != ProbeStatus.Ok || result.Value is null)
        {
            TcpSnapshotsFailed++;
            if (!_tcpUnavailableReported)
            {
                _tcpUnavailableReported = true;
                Publish(new Observation { EventType = EventTypes.CheckUnavailable, Source = Source, EventTime = now, Category = EventCategory.Coverage }
                    .With("check", "loopback_tcp").With("api", result.Api ?? "GetExtendedTcpTable").With("status", result.Status.ToString())
                    .With("win32_error", result.ErrorCode?.ToString(CultureInfo.InvariantCulture)).With("reason", result.Detail));
            }
            return;
        }
        TcpSnapshotsOk++;
        foreach (var hit in FindLoopbackPeers(result.Value, roblox.Keys.ToHashSet(), _selfPid))
        {
            var (ident, robloxImage) = roblox[hit.RobloxPid];
            var key = $"{hit.PeerPid}|{byPid.GetValueOrDefault(hit.PeerPid)?.ExeName}|{hit.RobloxPid}|{hit.ServicePort}";
            if (!_ipcReported.Add(key)) continue;
            var details = _inspector.GetDetails(hit.PeerPid);
            var actor = new ProcessIdentity(hit.PeerPid, details.Value?.StartTime);
            var actorImage = details.Value?.ImagePath;
            if (actorImage is not null && _matcher.IsRobloxImage(actorImage)) continue;
            IpcMatches++;
            var o = new Observation
            {
                EventType = EventTypes.LocalIpcToRoblox,
                Source = Source,
                EventTime = now,
                Subject = ident,
                SubjectImage = robloxImage,
                Actor = actor,
                ActorImage = actorImage,
                HashPath = actorImage,
                HashPurpose = actorImage is null ? HashPurpose.None : HashPurpose.ProcessImage,
            };
            o.With("actor_name", byPid.GetValueOrDefault(hit.PeerPid)?.ExeName)
             .With("direction", hit.RobloxIsClient ? "Roblox → proses lain (proses lain LISTEN)" : "proses lain → Roblox (Roblox LISTEN)")
             .With("service_port", hit.ServicePort.ToString(CultureInfo.InvariantCulture))
             .With("connection", hit.Description)
             .With("actor_details", details.Status == ProbeStatus.Ok ? null : details.Detail)
             .With("note", "metadata koneksi saja; isi lalu lintas tidak dibaca. Software lain (proxy, overlay, alat dev) juga bisa terhubung ke localhost");
            Publish(o);
        }
    }

    public sealed record LoopbackHit(int RobloxPid, int PeerPid, int ServicePort, bool RobloxIsClient, string Description);

    /// <summary>Pasangkan koneksi loopback milik Roblox dengan pemilik sisi lainnya (bukan Roblox, bukan sistem, bukan checker).</summary>
    public static List<LoopbackHit> FindLoopbackPeers(IReadOnlyList<TcpConnection> table, HashSet<int> robloxPids, int selfPid)
    {
        var hits = new List<LoopbackHit>();
        var loop = table.Where(c => c.IsLoopback).ToList();
        bool Foreign(int pid) => pid is not (0 or 4) && pid != selfPid && !robloxPids.Contains(pid);

        foreach (var r in loop.Where(c => robloxPids.Contains(c.OwnerPid)))
        {
            if (r.State == "LISTEN")
            {
                // Proses lain menyambung ke port yang di-listen Roblox.
                foreach (var p in loop.Where(c => Foreign(c.OwnerPid) && c.State != "LISTEN" && c.RemotePort == r.LocalPort))
                    hits.Add(new LoopbackHit(r.OwnerPid, p.OwnerPid, r.LocalPort, false,
                        $"{p.LocalAddress}:{p.LocalPort} → {r.LocalAddress}:{r.LocalPort} ({p.State})"));
                continue;
            }
            // Roblox menyambung ke port milik proses lain (listener atau ujung koneksi yang sama).
            var peer = loop.FirstOrDefault(p => Foreign(p.OwnerPid) && p.LocalPort == r.RemotePort &&
                                                 (p.State == "LISTEN" || p.RemotePort == r.LocalPort));
            if (peer is not null)
                hits.Add(new LoopbackHit(r.OwnerPid, peer.OwnerPid, r.RemotePort, true,
                    $"{r.LocalAddress}:{r.LocalPort} → {r.RemoteAddress}:{r.RemotePort} ({r.State})"));
        }
        return hits.DistinctBy(h => (h.RobloxPid, h.PeerPid, h.ServicePort)).ToList();
    }

    public sealed record FolderMatch(string Root, List<string> Markers);

    /// <summary>
    /// Pola folder executor (standar API executor: writefile → workspace, script auto-run → autoexec), dicek di folder exe dan induknya.
    /// Cocok bila: autoexec + workspace, atau salah satunya + folder editor Monaco. Nama executor tidak dipakai.
    /// </summary>
    public static FolderMatch? MatchExecutorFolder(string exePath)
    {
        var dir = Path.GetDirectoryName(exePath);
        for (var level = 0; level < 2 && !string.IsNullOrEmpty(dir); level++)
        {
            if (Path.GetPathRoot(dir) is { } root && string.Equals(Path.TrimEndingDirectorySeparator(root), Path.TrimEndingDirectorySeparator(dir), StringComparison.OrdinalIgnoreCase))
                break;
            var m = MarkersIn(dir);
            var autoexec = m.Contains("autoexec");
            var workspace = m.Contains("workspace");
            var monaco = m.Contains("monaco");
            if (autoexec && workspace || (autoexec || workspace) && monaco) return new FolderMatch(dir, m);
            dir = Path.GetDirectoryName(dir);
        }
        return null;
    }

    private static List<string> MarkersIn(string dir)
    {
        var found = new List<string>();
        string[] subs;
        try { subs = Directory.GetDirectories(dir); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return found; }
        foreach (var s in subs)
        {
            var name = Path.GetFileName(s).ToLowerInvariant();
            if (name is "autoexec" or "autoexecute" or "autorun") Add("autoexec");
            else if (name is "workspace") Add("workspace");
            else if (name is "scripts") Add("scripts");
            else if (name.StartsWith("monaco", StringComparison.Ordinal)) Add("monaco");
            else if (name is "bin" or "resources" or "ui")
            {
                try
                {
                    if (Directory.GetDirectories(s).Any(x => Path.GetFileName(x).StartsWith("monaco", StringComparison.OrdinalIgnoreCase))) Add("monaco");
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
            }
        }
        return found;

        void Add(string marker)
        {
            if (!found.Contains(marker)) found.Add(marker);
        }
    }

    public static bool IsUserWritableLocation(string path)
    {
        var p = path.Replace('/', '\\');
        return p.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase) ||
               p.Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase) ||
               p.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) ||
               p.Contains(@"\Desktop\", StringComparison.OrdinalIgnoreCase);
    }

    private static Observation Signal(string type, DateTimeOffset now, ProcessIdentity actor, string path) => new()
    {
        EventType = type,
        Source = Source,
        EventTime = now,
        Actor = actor,
        ActorImage = path,
        HashPath = path,
        HashPurpose = HashPurpose.ProcessImage,
    };

    private static bool IsUnder(string path, string? dir) =>
        !string.IsNullOrEmpty(dir) && path.StartsWith(dir.TrimEnd('\\', '/') + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);

    private void Publish(Observation o) => _bus.TryPublish(o);
}
