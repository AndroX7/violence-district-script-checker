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
///   U  overlay di atas Roblox dari proses yang tanda tangannya tidak Valid (OVERLAY_OVER_ROBLOX)
///   H  U yang juga disembunyikan dari screenshot/share screen (capture_hidden=yes). Bukan kategori perilaku baru (jendela yang
///      sama), tapi cukup untuk REVIEW sendiri: overlay sah tidak punya alasan bersembunyi dari rekaman.
///   P  named pipe baru yang muncul berdekatan dengan proses unsigned baru ini (PIPE_NEAR_NEW_PROCESS, pengaitan berdasarkan
///      waktu). Dihitung sebagai kategori IPC, tapi tidak pernah cukup untuk HIGH karena pemilik pipe tidak dipastikan.
///   C  provenance mencurigakan: UNSIGNED_USER_PROCESS, atau EXECUTABLE_PROVENANCE suspicious=yes (unsigned/ter-pack).
///      Tidak pernah dihitung sendirian, hanya menguatkan D/E/U.
/// Kategori perilaku independen: Akses (D atau E), IPC (A, atau P), Folder (B), UI (U).
/// Aturan EXECUTOR_BEHAVIOR_SUSPECTED:
///   D + ≥1 kategori perilaku lain (tanpa P)    → HIGH
///   ≥2 kategori perilaku (mis. A+B, E+U, E+A)  → REVIEW (keyakinan tinggi)
///   D/E/U + C                                  → REVIEW (pola executor external/ESP: proses unsigned/ter-pack di memori/layar Roblox)
///   H                                          → REVIEW (ESP yang disembunyikan dari share screen)
///   satu sinyal                                → tidak ada temuan korelasi (sinyalnya sendiri maksimal REVIEW)
/// Temuan ditulis ulang hanya bila tingkatnya naik.
/// </summary>
public sealed class ExecutorCorrelator
{
    [Flags]
    private enum Sig { None = 0, A = 1, B = 2, C = 4, D = 8, E = 16, U = 32, H = 64, P = 128 }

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
            EventTypes.PipeNearNewProcess => Sig.P,
            EventTypes.ExecutorFolderPattern => Sig.B,
            EventTypes.UnsignedUserProcess => Sig.C,
            EventTypes.ExecutableProvenance when o.Get("suspicious") == "yes" => Sig.C,
            EventTypes.OverlayOverRoblox when !(o.Get("signature")?.StartsWith("Valid", StringComparison.OrdinalIgnoreCase) ?? false) => Sig.U,
            EventTypes.SuspectedInjection or EventTypes.RemoteThreadObserved => Sig.D,
            EventTypes.ProcessAccessObserved or EventTypes.ProcessHandleToRoblox when RuleEngine.IsWriteCapable(o.Get("granted_access")) => Sig.D,
            EventTypes.ProcessHandleToRoblox => Sig.E,
            _ => Sig.None,
        };
        if (sig == Sig.U && o.Get("capture_hidden") == "yes") sig |= Sig.H;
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
        if (sig.HasFlag(Sig.H)) a.EventIds[Sig.U] = o.EventId;
        else a.EventIds.TryAdd(sig, o.EventId);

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
         .With("pipe_event", a.EventIds.GetValueOrDefault(Sig.P))
         .With("folder_pattern_event", a.EventIds.GetValueOrDefault(Sig.B))
         .With("write_access_event", a.EventIds.GetValueOrDefault(Sig.D))
         .With("read_handle_event", a.EventIds.GetValueOrDefault(Sig.E))
         .With("overlay_event", a.EventIds.GetValueOrDefault(Sig.U))
         .With("provenance_event", a.EventIds.GetValueOrDefault(Sig.C))
         .With("actor", a.Identity?.ToString())
         .With("actor_image", a.Image)
         .With("note", "laporan mencantumkan path dan hash pelaku (lihat enrichment sinyal); nama executor tidak dipakai");
        results.Add(f);
        return results;
    }

    /// <summary>0 = belum ada temuan, 1 = REVIEW, 2 = HIGH. Lihat aturan di ringkasan kelas.</summary>
    private static int LevelOf(Sig s)
    {
        var d = s.HasFlag(Sig.D);
        var access = d || s.HasFlag(Sig.E);
        var strong = (access ? 1 : 0) + (s.HasFlag(Sig.A) ? 1 : 0) + (s.HasFlag(Sig.B) ? 1 : 0) + (s.HasFlag(Sig.U) ? 1 : 0);
        var behaviors = strong + (s.HasFlag(Sig.P) && !s.HasFlag(Sig.A) ? 1 : 0);
        if (d && strong >= 2) return 2;
        if (behaviors >= 2) return 1;
        if ((access || s.HasFlag(Sig.U)) && s.HasFlag(Sig.C)) return 1;
        if (s.HasFlag(Sig.H)) return 1;
        return 0;
    }

    private static string Describe(Sig s)
    {
        var parts = new List<string>(6);
        if (s.HasFlag(Sig.A)) parts.Add("A:koneksi localhost ke Roblox");
        if (s.HasFlag(Sig.P)) parts.Add("P:named pipe baru saat proses ini muncul");
        if (s.HasFlag(Sig.B)) parts.Add("B:pola folder executor");
        if (s.HasFlag(Sig.D)) parts.Add("D:akses tulis/thread ke Roblox");
        if (s.HasFlag(Sig.E)) parts.Add("E:handle baca memori Roblox");
        if (s.HasFlag(Sig.U)) parts.Add(s.HasFlag(Sig.H) ? "U:overlay di atas Roblox (disembunyikan dari capture)" : "U:overlay di atas Roblox");
        if (s.HasFlag(Sig.C)) parts.Add("C:unsigned/ter-pack");
        return string.Join(" + ", parts);
    }

    /// <summary>PID + image (tanpa waktu mulai) supaya event Sysmon (GUID) dan polling (PID+start) bisa digabung.</summary>
    private static string KeyOf(int pid, string? image) =>
        pid.ToString(System.Globalization.CultureInfo.InvariantCulture) + "|" + (image is null ? "?" : ProcessFileName(image).ToLowerInvariant());

    private static string ProcessFileName(string path) => RobloxMatcher.FileName(path);
}
