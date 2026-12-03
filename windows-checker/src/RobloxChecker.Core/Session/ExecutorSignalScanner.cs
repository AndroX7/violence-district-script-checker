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
///                              Dipindai rapat (FastScan) selama HandleBurstDuration setelah Roblox mulai atau proses baru muncul,
///                              supaya injector yang membuka handle sebentar tetap terlihat.
///   U  OVERLAY_OVER_ROBLOX     jendela topmost + layered/transparan milik proses lain menutupi ≥ 50% jendela Roblox (ESP/menu).
/// Setiap pelaku yang kena sinyal mendapat satu baris EXECUTABLE_PROVENANCE (tanda tangan, packer, Mark-of-the-Web, waktu file).
/// Proses yang tidak kena sinyal apa pun tidak dicatat.
/// </summary>
public sealed class ExecutorSignalScanner
{
    private const string Source = "ExecutorSignals";
    private const int MaxCache = 4096;

    private readonly IProcessInspector _inspector;
    private readonly IConnectionSource? _connections;
    private readonly IHandleSource? _handles;
    private readonly IWindowSource? _windows;
    private readonly ProvenanceInspector _provenance;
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
    private readonly HashSet<string> _overlayReported = new(StringComparer.Ordinal);
    private readonly HashSet<string> _provenanceReported = new(StringComparer.Ordinal);
    private readonly HashSet<int> _knownRoblox = [];
    private readonly HashSet<int> _fastPids = [];
    private DateTimeOffset _burstUntil = DateTimeOffset.MinValue;
    private bool _windowsUnavailableReported;
    private bool _initialized;
    private bool _tcpUnavailableReported;
    private bool _handlesUnavailableReported;
    private bool _signatureUnavailableReported;

    public ExecutorSignalScanner(IProcessInspector inspector, IConnectionSource? connections, ISignatureVerifier signatures,
        RobloxMatcher matcher, EventBus bus, ExecutorScriptCollector? scripts, int selfPid, IHandleSource? handles = null,
        IWindowSource? windows = null)
    {
        _inspector = inspector;
        _connections = connections;
        _handles = handles;
        _windows = windows;
        _provenance = new ProvenanceInspector(signatures);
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
    public int OverlayMatches { get; private set; }
    public int FastHandleScans { get; private set; }

    /// <summary>Proses unsigned dari folder pengguna yang muncul saat Roblox berjalan (untuk mengaitkan named pipe baru).</summary>
    public sealed record RecentProcess(ProcessIdentity Identity, string Image, string ExeName, DateTimeOffset SeenAt);
    private readonly List<RecentProcess> _recentUnsigned = [];

    /// <summary>Proses unsigned baru yang terlihat dalam rentang <paramref name="window"/> sebelum <paramref name="now"/>.</summary>
    public IReadOnlyList<RecentProcess> RecentUnsignedProcesses(DateTimeOffset now, TimeSpan window)
    {
        _recentUnsigned.RemoveAll(r => now - r.SeenAt > TimeSpan.FromMinutes(10));
        return _recentUnsigned.Where(r => now - r.SeenAt <= window).ToList();
    }
    /// <summary>Lama scan handle rapat setelah proses Roblox baru terlihat.</summary>
    public TimeSpan HandleBurstDuration { get; init; } = TimeSpan.FromSeconds(120);
    /// <summary>Lama scan handle rapat setelah proses non-Roblox baru muncul saat Roblox berjalan.</summary>
    public TimeSpan NewProcessBurstDuration { get; init; } = TimeSpan.FromSeconds(60);
    public bool BurstActive(DateTimeOffset now) => now < _burstUntil;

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
                EmitProvenance(now, identity, path, p.ExeName);
            }

            if (newWhileRoblox && IsUserWritableLocation(path)) CheckUnsigned(now, identity, path, p.ExeName);
        }

        foreach (var pid in roblox.Keys)
            if (_knownRoblox.Add(pid)) Extend(now + HandleBurstDuration);

        if (roblox.Count > 0)
        {
            ScanLoopback(now, roblox, byPid);
            ScanHandles(now, roblox, byPid);
            ScanOverlays(now, roblox, byPid);
        }
    }

    /// <summary>
    /// Tick cepat di antara rekonsiliasi: snapshot proses (Toolhelp, murah). Proses baru saat Roblox berjalan memperpanjang burst;
    /// selama burst aktif, tabel handle dipindai tiap tick. Di luar burst tidak melakukan apa-apa selain snapshot.
    /// </summary>
    public void FastScan(DateTimeOffset now, IReadOnlyList<RawProcess> snapshot, IReadOnlyDictionary<int, (ProcessIdentity Identity, string? Image)> roblox)
    {
        var fresh = _fastPids.Count > 0 && snapshot.Any(p => !_fastPids.Contains(p.Pid));
        _fastPids.Clear();
        foreach (var p in snapshot) _fastPids.Add(p.Pid);
        if (roblox.Count == 0) return;
        if (fresh) Extend(now + NewProcessBurstDuration);
        if (!BurstActive(now)) return;
        FastHandleScans++;
        var byPid = new Dictionary<int, RawProcess>(snapshot.Count);
        foreach (var p in snapshot) byPid[p.Pid] = p;
        ScanHandles(now, roblox, byPid);
    }

    private void Extend(DateTimeOffset until)
    {
        if (until > _burstUntil) _burstUntil = until;
    }

    private void ScanOverlays(DateTimeOffset now, IReadOnlyDictionary<int, (ProcessIdentity Identity, string? Image)> roblox, Dictionary<int, RawProcess> byPid)
    {
        if (_windows is null) return;
        var result = _windows.Snapshot();
        if (result.Status != ProbeStatus.Ok || result.Value is null)
        {
            if (!_windowsUnavailableReported)
            {
                _windowsUnavailableReported = true;
                Publish(new Observation { EventType = EventTypes.CheckUnavailable, Source = Source, EventTime = now, Category = EventCategory.Coverage }
                    .With("check", "overlay_windows").With("api", result.Api ?? "EnumWindows").With("status", result.Status.ToString())
                    .With("win32_error", result.ErrorCode?.ToString(CultureInfo.InvariantCulture)).With("reason", result.Detail));
            }
            return;
        }
        var windows = result.Value;
        foreach (var robloxPid in roblox.Keys)
        {
            var main = windows.Where(w => w.Visible && w.Pid == robloxPid).MaxBy(w => w.Area);
            if (main is null || main.Area < 200 * 200) continue;
            foreach (var w in windows)
            {
                if (w.Pid is 0 or 4 || w.Pid == _selfPid || roblox.ContainsKey(w.Pid)) continue;
                if (!IsOverlayOver(w, main, out var coverage) && !IsCaptureHiddenOver(w, main, out coverage)) continue;
                var name = byPid.GetValueOrDefault(w.Pid)?.ExeName;
                if (name is not null && _matcher.IsRobloxName(name)) continue;
                var key = $"{w.Pid}|{name}|{robloxPid}|{w.HiddenFromCapture}";
                if (_overlayReported.Count >= MaxCache || !_overlayReported.Add(key)) continue;

                var details = _inspector.GetDetails(w.Pid);
                var image = details.Value?.ImagePath;
                if (image is not null && _matcher.IsRobloxImage(image)) continue;
                var actor = new ProcessIdentity(w.Pid, details.Value?.StartTime);
                var sig = image is not null && _signatures.IsAvailable ? _signatures.Verify(image) : null;
                var (ident, robloxImage) = roblox[robloxPid];

                OverlayMatches++;
                var o = new Observation
                {
                    EventType = EventTypes.OverlayOverRoblox,
                    Source = Source,
                    EventTime = now,
                    Subject = ident,
                    SubjectImage = robloxImage,
                    Actor = actor,
                    ActorImage = image,
                    HashPath = image,
                    HashPurpose = image is null ? HashPurpose.None : HashPurpose.ProcessImage,
                };
                o.With("actor_name", name).With("window_class", w.ClassName)
                 .With("ex_style", "0x" + w.ExStyle.ToString("X", CultureInfo.InvariantCulture)).With("flags", ExStyleNames(w.ExStyle))
                 .With("coverage", $"{Math.Round(coverage * 100):0}% jendela Roblox")
                 .With("capture_hidden", w.HiddenFromCapture ? "yes" : null)
                 .With("display_affinity", w.HiddenFromCapture ? AffinityName(w.DisplayAffinity) : null)
                 .With("signature", sig?.Status).With("signer", sig?.Signer)
                 .With("actor_details", details.Status == ProbeStatus.Ok ? null : details.Detail)
                 .With("note", "judul jendela dan isi layar tidak diambil. Discord/NVIDIA/Steam/OBS/Medal/Xbox Game Bar juga membuat overlay seperti ini");
                Publish(o);
                if (image is not null) EmitProvenance(now, actor, image, name);
            }
        }
    }

    // WS_EX_TOPMOST 0x8, WS_EX_TRANSPARENT 0x20, WS_EX_LAYERED 0x80000, WS_EX_TOOLWINDOW 0x80, WS_EX_NOACTIVATE 0x8000000
    private const uint ExTopmost = 0x8, ExTransparent = 0x20, ExLayered = 0x80000, ExToolWindow = 0x80, ExNoActivate = 0x8000000;

    /// <summary>Overlay: terlihat, topmost, layered/transparan (klik tembus), dan menutupi ≥ 50% jendela Roblox.</summary>
    public static bool IsOverlayOver(WindowInfo w, WindowInfo target, out double coverage)
    {
        coverage = 0;
        if (!w.Visible || (w.ExStyle & ExTopmost) == 0 || (w.ExStyle & (ExLayered | ExTransparent)) == 0 || target.Area <= 0) return false;
        long ix = Math.Max(0, Math.Min(w.Right, target.Right) - Math.Max(w.Left, target.Left));
        long iy = Math.Max(0, Math.Min(w.Bottom, target.Bottom) - Math.Max(w.Top, target.Top));
        coverage = (double)(ix * iy) / target.Area;
        return coverage >= 0.5;
    }

    /// <summary>
    /// Jendela yang disembunyikan dari capture (SetWindowDisplayAffinity) dan menumpuk di atas Roblox, walau bukan overlay
    /// klik-tembus: pemain melihatnya, tapi screenshot/share screen ke admin tidak. Minimal 100×100 px tumpang tindih.
    /// </summary>
    public static bool IsCaptureHiddenOver(WindowInfo w, WindowInfo target, out double coverage)
    {
        coverage = 0;
        if (!w.Visible || !w.HiddenFromCapture || target.Area <= 0) return false;
        long ix = Math.Max(0, Math.Min(w.Right, target.Right) - Math.Max(w.Left, target.Left));
        long iy = Math.Max(0, Math.Min(w.Bottom, target.Bottom) - Math.Max(w.Top, target.Top));
        coverage = (double)(ix * iy) / target.Area;
        return ix * iy >= 100 * 100;
    }

    public static string AffinityName(uint affinity) => affinity switch
    {
        0x11 => "WDA_EXCLUDEFROMCAPTURE",
        0x1 => "WDA_MONITOR",
        _ => "0x" + affinity.ToString("X", CultureInfo.InvariantCulture),
    };

    public static string ExStyleNames(uint ex)
    {
        var names = new List<string>(5);
        if ((ex & ExTopmost) != 0) names.Add("TOPMOST");
        if ((ex & ExLayered) != 0) names.Add("LAYERED");
        if ((ex & ExTransparent) != 0) names.Add("TRANSPARENT");
        if ((ex & ExToolWindow) != 0) names.Add("TOOLWINDOW");
        if ((ex & ExNoActivate) != 0) names.Add("NOACTIVATE");
        return string.Join("|", names);
    }

    /// <summary>Satu baris asal-usul per pelaku (PID + image). suspicious=yes (unsigned/ter-pack) dihitung korelator sebagai C.</summary>
    private void EmitProvenance(DateTimeOffset now, ProcessIdentity actor, string image, string? name)
    {
        var key = actor.Pid.ToString(CultureInfo.InvariantCulture) + "|" + image;
        if (_provenanceReported.Count >= MaxCache || !_provenanceReported.Add(key)) return;
        var p = _provenance.Inspect(image);
        var o = new Observation
        {
            EventType = EventTypes.ExecutableProvenance,
            Source = Source,
            EventTime = now,
            Actor = actor,
            ActorImage = image,
        };
        o.With("name", name ?? Path.GetFileName(image));
        p.AddTo(o);
        o.With("suspicious", p.Suspicious ? "yes" : "no")
         .With("note", "asal-usul file pelaku sinyal lain. Unsigned/packer/lokasi download saja bukan bukti");
        Publish(o);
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
            if (image is not null) EmitProvenance(now, actor, image, name);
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
        if (_recentUnsigned.Count < 256) _recentUnsigned.Add(new RecentProcess(identity, path, exeName, now));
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
            if (actorImage is not null) EmitProvenance(now, actor, actorImage, byPid.GetValueOrDefault(hit.PeerPid)?.ExeName);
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
            if (MatchDirectory(dir) is { } match) return match;
            dir = Path.GetDirectoryName(dir);
        }
        return null;
    }

    /// <summary>Pola executor pada satu folder (tanpa naik ke induk). Hanya nama subfolder yang dibaca.</summary>
    public static FolderMatch? MatchDirectory(string dir)
    {
        var m = MarkersIn(dir);
        var autoexec = m.Contains("autoexec");
        var workspace = m.Contains("workspace");
        var monaco = m.Contains("monaco");
        return autoexec && workspace || (autoexec || workspace) && monaco ? new FolderMatch(dir, m) : null;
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
