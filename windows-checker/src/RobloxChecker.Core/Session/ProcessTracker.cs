using System.Globalization;
using RobloxChecker.Core.Analysis;
using RobloxChecker.Core.Config;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Pipeline;

namespace RobloxChecker.Core.Session;

/// <summary>
/// Rekonsiliasi berkala proses Roblox (default tiap 10 dtk). Menangani beberapa proses, berhenti, restart,
/// dan PID yang dipakai ulang (identitas = PID + waktu mulai). Pemeriksaan modul hanya untuk proses Roblox yang dipantau.
/// </summary>
public sealed class ProcessTracker
{
    private const string Source = "ProcessTracker";

    private sealed class Tracked
    {
        public required ProcessIdentity Identity { get; init; }
        public required string ExeName { get; init; }
        public string? ImagePath { get; init; }
        public DateTimeOffset LastModuleCheck { get; set; } = DateTimeOffset.MinValue;
        public HashSet<string>? Modules { get; set; }
        public bool ModuleUnavailableReported { get; set; }
        public MemoryMapSummary? LastMemoryMap { get; set; }
        public bool MemoryUnavailableReported { get; set; }
    }

    private readonly IProcessSource _source;
    private readonly IProcessInspector _inspector;
    private readonly EventBus _bus;
    private readonly RobloxMatcher _matcher;
    private readonly ProcessRegistry _registry;
    private readonly CheckerConfig _config;
    private readonly Dictionary<int, Tracked> _tracked = new();
    private readonly string _windowsDir;
    private bool _snapshotUnavailableReported;

    public ProcessTracker(IProcessSource source, IProcessInspector inspector, EventBus bus, RobloxMatcher matcher,
        ProcessRegistry registry, CheckerConfig config)
    {
        _source = source;
        _inspector = inspector;
        _bus = bus;
        _matcher = matcher;
        _registry = registry;
        _config = config;
        _windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
    }

    public int TrackedCount => _tracked.Count;
    /// <summary>Snapshot proses terakhir (hanya untuk sinyal executor; tidak ditulis ke laporan).</summary>
    public IReadOnlyList<RawProcess> LastSnapshot { get; private set; } = [];
    public IReadOnlyDictionary<int, (ProcessIdentity Identity, string? Image)> RobloxProcesses =>
        _tracked.ToDictionary(kv => kv.Key, kv => (kv.Value.Identity, kv.Value.ImagePath));
    public int TotalSeen { get; private set; }
    public int ModuleChecksOk { get; private set; }
    public int ModuleChecksUnavailable { get; private set; }
    public int MemoryScansOk { get; private set; }
    public int MemoryScansUnavailable { get; private set; }
    /// <summary>Executable yang folder-nya boleh dianggap folder versi Roblox (launcher bisa berada di Downloads, jadi tidak termasuk).</summary>
    public static readonly string[] ClientExecutables = ["RobloxPlayerBeta.exe", "RobloxStudioBeta.exe"];

    public IEnumerable<string> RunningImageDirectories =>
        _tracked.Values
            .Where(t => ClientExecutables.Contains(t.ExeName, StringComparer.OrdinalIgnoreCase))
            .Select(t => t.ImagePath).OfType<string>()
            .Select(Path.GetDirectoryName).OfType<string>()
            .Distinct(StringComparer.OrdinalIgnoreCase);

    public void Reconcile(DateTimeOffset now, bool checkModules)
    {
        IReadOnlyList<RawProcess> snapshot;
        try
        {
            snapshot = _source.Snapshot();
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            if (!_snapshotUnavailableReported)
            {
                _snapshotUnavailableReported = true;
                Publish(Coverage(EventTypes.CheckUnavailable, now).With("check", "process_snapshot").With("api", "IProcessSource.Snapshot (CreateToolhelp32Snapshot)")
                    .With("exception", e.GetType().Name).With("hresult", $"0x{e.HResult:X8}").With("reason", e.Message));
            }
            return;
        }

        LastSnapshot = snapshot;
        var byPid = new Dictionary<int, RawProcess>(snapshot.Count);
        foreach (var p in snapshot) byPid[p.Pid] = p;

        var alive = new HashSet<int>();
        foreach (var p in snapshot)
        {
            if (!_matcher.IsRobloxName(p.ExeName)) continue;
            var details = _inspector.GetDetails(p.Pid);
            var imagePath = details.Value?.ImagePath;
            if (imagePath is not null && !_matcher.IsRobloxImage(imagePath)) continue; // mis. Windows10Universal milik aplikasi lain
            if (imagePath is null && p.ExeName.Equals("Windows10Universal.exe", StringComparison.OrdinalIgnoreCase)) continue;

            var identity = new ProcessIdentity(p.Pid, details.Value?.StartTime);
            alive.Add(p.Pid);

            if (_tracked.TryGetValue(p.Pid, out var existing))
            {
                if (SameProcess(existing.Identity, identity)) continue;
                // PID dipakai ulang: proses lama sudah berhenti, ini proses baru.
                Exited(existing, now, "PID dipakai ulang oleh proses baru");
            }

            var tracked = new Tracked { Identity = identity, ExeName = p.ExeName, ImagePath = imagePath };
            _tracked[p.Pid] = tracked;
            TotalSeen++;
            _registry.Register(p.Pid, identity.StartTime, null, imagePath);

            var o = new Observation
            {
                EventType = EventTypes.ProcessSeen,
                Source = Source,
                EventTime = identity.StartTime is { } st && st > now.AddSeconds(-_config.ProcessReconcileSeconds * 2) ? st : now,
                Subject = identity,
                SubjectImage = imagePath,
                HashPath = imagePath,
                HashPurpose = imagePath is null ? HashPurpose.None : HashPurpose.ProcessImage,
            };
            o.With("name", p.ExeName).With("detected_at", Time.Iso(now));
            if (details.Status != ProbeStatus.Ok)
                o.With("details_unavailable", details.Status.ToString()).With("api", details.Api)
                 .With("win32_error", details.ErrorCode?.ToString(CultureInfo.InvariantCulture)).With("error_detail", details.Detail);
            if (details.Value?.Problems is { } problems) o.With("details_partial", problems);
            DescribeParent(o, p, byPid, identity);
            Publish(o);
        }

        foreach (var pid in _tracked.Keys.Where(pid => !alive.Contains(pid)).ToList())
            Exited(_tracked[pid], now, "tidak ada di snapshot proses");

        if (!checkModules) return;
        foreach (var t in _tracked.Values)
        {
            if (now - t.LastModuleCheck < TimeSpan.FromSeconds(_config.ModuleRecheckSeconds)) continue;
            t.LastModuleCheck = now;
            CheckModules(t, now);
        }
    }

    private static bool SameProcess(ProcessIdentity a, ProcessIdentity b) =>
        a.StartTime is null || b.StartTime is null || (a.StartTime.Value - b.StartTime.Value).Duration() < TimeSpan.FromSeconds(1);

    private void DescribeParent(Observation o, RawProcess p, Dictionary<int, RawProcess> byPid, ProcessIdentity child)
    {
        o.With("parent_pid", p.ParentPid.ToString(CultureInfo.InvariantCulture));
        if (!byPid.TryGetValue(p.ParentPid, out var parent))
        {
            o.With("parent", "sudah berhenti atau tidak terlihat");
            return;
        }
        var pd = _inspector.GetDetails(parent.Pid);
        if (pd.Value?.StartTime is { } ps && child.StartTime is { } cs && ps > cs)
        {
            o.With("parent", $"PID {p.ParentPid} kini dipakai proses lain ({parent.ExeName}); parent asli sudah berhenti");
            return;
        }
        o.With("parent_name", parent.ExeName);
        if (pd.Value?.ImagePath is { } path) o.With("parent_image", path);
        if (pd.Value?.StartTime is { } start) o.With("parent_start", Time.Iso(start));
    }

    private void Exited(Tracked t, DateTimeOffset now, string reason)
    {
        _tracked.Remove(t.Identity.Pid);
        _registry.MarkExited(t.Identity, now);
        var o = new Observation
        {
            EventType = EventTypes.ProcessExited,
            Source = Source,
            EventTime = now,
            Subject = t.Identity,
            SubjectImage = t.ImagePath,
        };
        o.With("name", t.ExeName).With("reason", reason)
         .With("note", $"terdeteksi saat rekonsiliasi; waktu berhenti sebenarnya ≤ {_config.ProcessReconcileSeconds} dtk sebelumnya");
        Publish(o);
    }

    private void CheckModules(Tracked t, DateTimeOffset now)
    {
        var result = _inspector.GetModules(t.Identity.Pid, _config.MaxModulesPerProcess);
        if (result.Status != ProbeStatus.Ok || result.Value is null)
        {
            ModuleChecksUnavailable++;
            if (t.ModuleUnavailableReported) return;
            t.ModuleUnavailableReported = true;
            var o = Coverage(EventTypes.CheckUnavailable, now, t.Identity, t.ImagePath);
            DescribeFailure(o.With("check", "module_enumeration"), result.Status, result.Api, result.ErrorCode, result.Detail);
            Publish(o);
            return;
        }

        ModuleChecksOk++;
        var current = new HashSet<string>(result.Value.Select(m => m.Path), StringComparer.OrdinalIgnoreCase);
        var processDir = t.ImagePath is null ? null : Path.GetDirectoryName(t.ImagePath);

        if (t.Modules is null)
        {
            var system = 0;
            var own = 0;
            foreach (var m in result.Value)
            {
                if (IsUnder(m.Path, _windowsDir)) { system++; continue; }
                if (processDir is not null && IsUnder(m.Path, processDir)) { own++; continue; }
                PublishModule(t, m, now, EventTypes.ModuleSeen, "awal");
            }
            var summary = new Observation { EventType = EventTypes.ModuleSnapshot, Source = Source, EventTime = now, Subject = t.Identity, SubjectImage = t.ImagePath };
            summary.With("total", result.Value.Count.ToString(CultureInfo.InvariantCulture))
                   .With("windows_dir", system.ToString(CultureInfo.InvariantCulture))
                   .With("roblox_dir", own.ToString(CultureInfo.InvariantCulture))
                   .With("other_listed_individually", (result.Value.Count - system - own).ToString(CultureInfo.InvariantCulture));
            Publish(summary);
        }
        else
        {
            foreach (var m in result.Value)
                if (!t.Modules.Contains(m.Path)) PublishModule(t, m, now, EventTypes.ModuleSeen, "baru sejak pemeriksaan sebelumnya");
            foreach (var gone in t.Modules.Where(p => !current.Contains(p)))
            {
                var o = new Observation { EventType = EventTypes.ModuleUnloaded, Source = Source, EventTime = now, Subject = t.Identity, SubjectImage = t.ImagePath };
                Publish(o.With("path", gone));
            }
        }
        t.Modules = current;
    }

    private void PublishModule(Tracked t, ModuleInfo m, DateTimeOffset now, string type, string when)
    {
        var o = new Observation
        {
            EventType = type,
            Source = Source,
            EventTime = now,
            Subject = t.Identity,
            SubjectImage = t.ImagePath,
            HashPath = IsUnder(m.Path, _windowsDir) ? null : m.Path,
            HashPurpose = HashPurpose.Module,
        };
        o.With("path", m.Path).With("base", $"0x{m.BaseAddress:X}").With("size", m.Size.ToString(CultureInfo.InvariantCulture)).With("when", when);
        Publish(o);
    }

    /// <summary>Mode Advanced: metadata peta memori, dibatasi waktu dan jumlah region. Tanpa dump isi memori.</summary>
    public void ScanMemory(DateTimeOffset now, CancellationToken ct)
    {
        foreach (var t in _tracked.Values.ToList())
        {
            if (ct.IsCancellationRequested) return;
            var result = _inspector.GetMemoryMap(t.Identity.Pid, _config.MemoryScanMaxRegions,
                TimeSpan.FromMilliseconds(_config.MemoryScanMaxDurationMs), ct);
            if (result.Status != ProbeStatus.Ok || result.Value is null)
            {
                MemoryScansUnavailable++;
                if (t.MemoryUnavailableReported) continue;
                t.MemoryUnavailableReported = true;
                var c = Coverage(EventTypes.CheckUnavailable, now, t.Identity, t.ImagePath);
                DescribeFailure(c.With("check", "memory_map"), result.Status, result.Api, result.ErrorCode, result.Detail);
                Publish(c);
                continue;
            }
            MemoryScansOk++;
            var m = result.Value;
            var o = new Observation { EventType = EventTypes.MemoryMapSummary, Source = "MemoryMap", EventTime = now, Subject = t.Identity, SubjectImage = t.ImagePath };
            o.With("regions", I(m.Regions)).With("committed", I(m.CommittedRegions)).With("image_exec", I(m.ImageExecRegions))
             .With("mapped_exec", I(m.MappedExecRegions)).With("private_exec", I(m.PrivateExecRegions))
             .With("private_exec_bytes", m.PrivateExecBytes.ToString(CultureInfo.InvariantCulture))
             .With("rwx", I(m.RwxRegions)).With("private_rwx", I(m.PrivateRwxRegions))
             .With("truncated", m.Truncated ? "yes (" + (m.StopReason ?? "batas") + ")" : "no")
             .With("duration_ms", ((int)m.Duration.TotalMilliseconds).ToString(CultureInfo.InvariantCulture));
            if (t.LastMemoryMap is { } prev)
                o.With("private_exec_delta", (m.PrivateExecRegions - prev.PrivateExecRegions).ToString(CultureInfo.InvariantCulture))
                 .With("private_rwx_delta", (m.PrivateRwxRegions - prev.PrivateRwxRegions).ToString(CultureInfo.InvariantCulture));
            t.LastMemoryMap = m;
            Publish(o);
        }
    }

    /// <summary>Catat API dan kode error apa adanya. Penyebab tidak ditebak (bisa hak akses, proteksi proses, proses berhenti, dll.).</summary>
    private static void DescribeFailure(Observation o, ProbeStatus status, string? api, int? code, string? detail) =>
        o.With("status", status.ToString()).With("api", api ?? "tidak diketahui")
         .With("win32_error", code?.ToString(CultureInfo.InvariantCulture) ?? "tidak ada").With("reason", detail)
         .With("note", "penyebab tidak dipastikan dari kode error saja; checker tidak mencoba melewati penolakan");

    private static string I(int v) => v.ToString(CultureInfo.InvariantCulture);

    private static bool IsUnder(string path, string? dir) =>
        !string.IsNullOrEmpty(dir) && path.StartsWith(dir.TrimEnd('\\', '/') + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);

    private static Observation Coverage(string type, DateTimeOffset now, ProcessIdentity? subject = null, string? image = null) =>
        new() { EventType = type, Source = Source, EventTime = now, Category = EventCategory.Coverage, Subject = subject, SubjectImage = image };

    private void Publish(Observation o) => _bus.TryPublish(o);
}
