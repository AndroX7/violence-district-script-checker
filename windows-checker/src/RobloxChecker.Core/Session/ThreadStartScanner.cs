using System.Globalization;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Pipeline;

namespace RobloxChecker.Core.Session;

/// <summary>
/// ROBLOX_THREAD_UNBACKED_START: thread di proses Roblox yang alamat awalnya berada di memori tanpa file modul
/// (region private/mapped, atau di luar semua modul yang terdaftar). Ini jejak yang tertinggal setelah DLL di-inject
/// secara manual map lalu injector-nya ditutup: tidak ada handle, tidak ada modul, tapi thread-nya tetap berjalan.
/// Hanya alamat dan tipe region yang dibaca; isi memori tidak dibaca. Thread dikelompokkan per AllocationBase supaya
/// satu blok kode dengan banyak thread menjadi satu temuan. Dicek tiap ModuleRecheckSeconds untuk tiap proses Roblox.
/// </summary>
public sealed class ThreadStartScanner
{
    private const string Source = "ThreadStart";
    private const int MaxThreads = 4096;
    private const int MaxIdsListed = 10;

    private readonly IProcessInspector _inspector;
    private readonly EventBus _bus;
    private readonly HashSet<string> _reported = new(StringComparer.Ordinal);
    private readonly HashSet<string> _unavailableReported = new(StringComparer.Ordinal);
    private readonly HashSet<string> _firstScanDone = new(StringComparer.Ordinal);

    public ThreadStartScanner(IProcessInspector inspector, EventBus bus)
    {
        _inspector = inspector;
        _bus = bus;
    }

    public int ScansOk { get; private set; }
    public int ScansFailed { get; private set; }
    public int ThreadsChecked { get; private set; }
    public int UnbackedGroups { get; private set; }
    public int Undetermined { get; private set; }

    public void Scan(DateTimeOffset now, IReadOnlyDictionary<int, (ProcessIdentity Identity, string? Image)> roblox)
    {
        foreach (var (pid, (identity, image)) in roblox)
        {
            var result = _inspector.GetThreadStarts(pid, MaxThreads);
            if (result.Status != ProbeStatus.Ok || result.Value is null)
            {
                ScansFailed++;
                if (!_unavailableReported.Add(identity.Key)) continue;
                Publish(new Observation
                    {
                        EventType = EventTypes.CheckUnavailable, Source = Source, EventTime = now, Category = EventCategory.Coverage,
                        Subject = identity, SubjectImage = image,
                    }
                    .With("check", "thread_start").With("status", result.Status.ToString()).With("api", result.Api)
                    .With("win32_error", result.ErrorCode?.ToString(CultureInfo.InvariantCulture)).With("reason", result.Detail)
                    .With("note", "checker tidak mencoba melewati penolakan; jalankan sebagai Administrator untuk cakupan penuh"));
                continue;
            }
            ScansOk++;
            ThreadsChecked += result.Value.Count;
            var firstScan = _firstScanDone.Add(identity.Key);

            // Region tidak terbaca → pakai daftar modul sebagai cadangan (alamat di luar semua modul = tanpa file).
            IReadOnlyList<ModuleInfo>? modules = null;
            if (result.Value.Any(t => t.RegionType is null && t.StartAddress != 0))
            {
                var m = _inspector.GetModules(pid, 4096);
                if (m.Status == ProbeStatus.Ok) modules = m.Value;
            }

            var groups = Classify(result.Value, modules, out var undetermined);
            Undetermined += undetermined;
            foreach (var group in groups)
            {
                var key = $"{identity.Key}|{group.Key}";
                if (!_reported.Add(key)) continue;
                UnbackedGroups++;
                var o = new Observation { EventType = EventTypes.RobloxThreadUnbackedStart, Source = Source, EventTime = now, Subject = identity, SubjectImage = image };
                o.With("thread_count", group.Threads.Count.ToString(CultureInfo.InvariantCulture))
                 .With("thread_ids", string.Join(", ", group.Threads.Take(MaxIdsListed).Select(t => t.ThreadId.ToString(CultureInfo.InvariantCulture))) +
                                     (group.Threads.Count > MaxIdsListed ? $" (+{group.Threads.Count - MaxIdsListed})" : ""))
                 .With("start_address", string.Join(", ", group.Threads.Take(3).Select(t => Hex(t.StartAddress))))
                 .With("allocation_base", group.AllocationBase is { } b ? Hex(b) : null)
                 .With("region_type", group.Region)
                 .With("protect", group.Protect is { } p ? "0x" + p.ToString("X", CultureInfo.InvariantCulture) : null)
                 .With("how", group.Region == "outside_modules" ? "alamat di luar semua modul terdaftar (region tidak terbaca)" : "VirtualQueryEx pada alamat awal thread")
                 .With("seen", firstScan ? "sudah ada saat pemeriksaan pertama (bisa di-inject sebelum checker mulai)" : "muncul selama sesi")
                 .With("note", "hanya alamat & tipe region yang dibaca; isi memori tidak dibaca. Pelaku injection tidak diketahui dari sini");
                Publish(o);
            }
        }
    }

    public sealed record UnbackedGroup(string Key, string Region, ulong? AllocationBase, uint? Protect, List<ThreadStartInfo> Threads);

    /// <summary>
    /// Kelompokkan thread yang mulai di luar memori modul. undetermined = thread yang region-nya tidak terbaca dan tidak ada
    /// daftar modul untuk dibandingkan (tidak dilaporkan).
    /// </summary>
    public static List<UnbackedGroup> Classify(IReadOnlyList<ThreadStartInfo> threads, IReadOnlyList<ModuleInfo>? modules, out int undetermined)
    {
        undetermined = 0;
        var groups = new Dictionary<string, UnbackedGroup>(StringComparer.Ordinal);
        foreach (var t in threads)
        {
            if (t.StartAddress == 0) continue;
            string region;
            ulong? allocBase = t.AllocationBase;
            switch (t.RegionType)
            {
                case "image":
                    continue;
                case "private" or "mapped":
                    region = t.RegionType;
                    break;
                default:
                    if (modules is null || modules.Count == 0) { undetermined++; continue; }
                    if (modules.Any(m => t.StartAddress >= m.BaseAddress && t.StartAddress < m.BaseAddress + m.Size)) continue;
                    region = "outside_modules";
                    // Tanpa AllocationBase, kelompokkan per 64 KiB (granularitas alokasi Windows).
                    allocBase ??= t.StartAddress & ~0xFFFFUL;
                    break;
            }
            var key = region + "@" + (allocBase is { } b ? Hex(b) : Hex(t.StartAddress));
            if (!groups.TryGetValue(key, out var g))
            {
                g = new UnbackedGroup(key, region, allocBase, t.Protect, []);
                groups[key] = g;
            }
            g.Threads.Add(t);
        }
        return groups.Values.ToList();
    }

    private static string Hex(ulong v) => "0x" + v.ToString("X", CultureInfo.InvariantCulture);

    private void Publish(Observation o) => _bus.TryPublish(o);
}
