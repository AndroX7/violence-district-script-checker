using RobloxChecker.Core.Model;

namespace RobloxChecker.Core.Analysis;

/// <summary>
/// Korelasi sinyal executor per proses pelaku selama sesi (executor biasanya tetap berjalan, jadi tidak pakai jendela pendek).
/// Sinyal independen:
///   A  LOCAL_IPC_TO_ROBLOX
///   B  EXECUTOR_FOLDER_PATTERN
///   D  akses tulis/buat thread ke Roblox: PROCESS_ACCESS_OBSERVED atau PROCESS_HANDLE_TO_ROBLOX (hak tulis),
///      REMOTE_THREAD_OBSERVED, atau SUSPECTED_INJECTION
///   E  handle baca memori saja ke Roblox: PROCESS_HANDLE_TO_ROBLOX (VM_READ tanpa hak tulis)
///   C  UNSIGNED_USER_PROCESS: tidak dihitung sendirian (lokasi/unsigned saja bukan bukti), hanya menguatkan D/E.
/// Aturan EXECUTOR_BEHAVIOR_SUSPECTED:
///   A + B                 → REVIEW (keyakinan tinggi)
///   E + A, E + B          → REVIEW
///   D + C, E + C          → REVIEW (pola executor external: proses unsigned membaca/menulis memori Roblox)
///   D + A, D + B          → HIGH
///   satu sinyal           → tidak ada temuan korelasi (sinyalnya sendiri maksimal REVIEW)
/// Temuan ditulis ulang hanya bila tingkatnya naik.
/// </summary>
public sealed class ExecutorCorrelator
{
    [Flags]
    private enum Sig { None = 0, A = 1, B = 2, C = 4, D = 8, E = 16 }

    private sealed class Actor
    {
        public required string Key { get; init; }
        public ProcessIdentity? Identity { get; set; }
        public string? Image { get; set; }
        public ProcessIdentity? Target { get; set; }
        public string? TargetImage { get; set; }
        public Sig Signals { get; set; }
        public Dictionary<Sig, string> EventIds { get; } = new();
        public int EmittedLevel { get; set; }
    }

    private readonly int _maxActors;
    private readonly Dictionary<string, Actor> _actors = new(StringComparer.Ordinal);

    public ExecutorCorrelator(int maxActors = 1024) => _maxActors = maxActors;

    public int Count => _actors.Count;

    public List<Observation> Add(Observation o)
    {
        var results = new List<Observation>(0);
        if (o.Origin is EventOrigin.CheckerSelf or EventOrigin.Historical || o.EventId is null || o.Actor is null) return results;

        var sig = o.EventType switch
        {
            EventTypes.LocalIpcToRoblox => Sig.A,
            EventTypes.ExecutorFolderPattern => Sig.B,
            EventTypes.UnsignedUserProcess => Sig.C,
            EventTypes.SuspectedInjection or EventTypes.RemoteThreadObserved => Sig.D,
            EventTypes.ProcessAccessObserved or EventTypes.ProcessHandleToRoblox when RuleEngine.IsWriteCapable(o.Get("granted_access")) => Sig.D,
            EventTypes.ProcessHandleToRoblox => Sig.E,
            _ => Sig.None,
        };
        if (sig == Sig.None) return results;

        var key = KeyOf(o.Actor.Pid, o.ActorImage);
        if (!_actors.TryGetValue(key, out var a))
        {
            if (_actors.Count >= _maxActors) return results;
            a = new Actor { Key = key };
            _actors[key] = a;
        }
        a.Identity ??= o.Actor;
        a.Image ??= o.ActorImage;
        if (o.Subject is not null && a.Target is null)
        {
            a.Target = o.Subject;
            a.TargetImage = o.SubjectImage;
        }
        a.Signals |= sig;
        a.EventIds.TryAdd(sig, o.EventId);

        var level = LevelOf(a.Signals);
        if (level <= a.EmittedLevel) return results;
        a.EmittedLevel = level;

        var f = new Observation
        {
            EventType = EventTypes.ExecutorBehaviorSuspected,
            Source = "ExecutorCorrelator",
            EventTime = o.EventTime,
            Origin = o.Origin,
            Category = EventCategory.Interpretation,
            Actor = a.Identity,
            ActorImage = a.Image,
            Subject = a.Target,
            SubjectImage = a.TargetImage,
        };
        f.With("level", level == 2 ? "high" : "review")
         .With("signals", Describe(a.Signals))
         .With("ipc_event", a.EventIds.GetValueOrDefault(Sig.A))
         .With("folder_pattern_event", a.EventIds.GetValueOrDefault(Sig.B))
         .With("write_access_event", a.EventIds.GetValueOrDefault(Sig.D))
         .With("read_handle_event", a.EventIds.GetValueOrDefault(Sig.E))
         .With("unsigned_context_event", a.EventIds.GetValueOrDefault(Sig.C))
         .With("actor", a.Identity?.ToString())
         .With("actor_image", a.Image)
         .With("note", "laporan mencantumkan path dan hash pelaku (lihat enrichment sinyal); nama executor tidak dipakai");
        results.Add(f);
        return results;
    }

    /// <summary>0 = belum ada temuan, 1 = REVIEW (A+B, E+A/B, D/E+C), 2 = HIGH (D + A/B).</summary>
    private static int LevelOf(Sig s)
    {
        var a = s.HasFlag(Sig.A);
        var b = s.HasFlag(Sig.B);
        var c = s.HasFlag(Sig.C);
        var d = s.HasFlag(Sig.D);
        var e = s.HasFlag(Sig.E);
        if (d && (a || b)) return 2;
        if (a && b) return 1;
        if (e && (a || b)) return 1;
        if ((d || e) && c) return 1;
        return 0;
    }

    private static string Describe(Sig s)
    {
        var parts = new List<string>(5);
        if (s.HasFlag(Sig.A)) parts.Add("A:koneksi localhost ke Roblox");
        if (s.HasFlag(Sig.B)) parts.Add("B:pola folder executor");
        if (s.HasFlag(Sig.D)) parts.Add("D:akses tulis/thread ke Roblox");
        if (s.HasFlag(Sig.E)) parts.Add("E:handle baca memori Roblox");
        if (s.HasFlag(Sig.C)) parts.Add("C:tanpa tanda tangan valid");
        return string.Join(" + ", parts);
    }

    /// <summary>PID + image (tanpa waktu mulai) supaya event Sysmon (GUID) dan polling (PID+start) bisa digabung.</summary>
    private static string KeyOf(int pid, string? image) =>
        pid.ToString(System.Globalization.CultureInfo.InvariantCulture) + "|" + (image is null ? "?" : ProcessFileName(image).ToLowerInvariant());

    private static string ProcessFileName(string path) => RobloxMatcher.FileName(path);
}
