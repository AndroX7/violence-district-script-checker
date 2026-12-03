using System.Globalization;
using System.Text.RegularExpressions;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Session;

namespace RobloxChecker.Gui.Services;

/// <summary>
/// Menyusun tampilan hasil dari event laporan. Tidak ada aturan deteksi baru: severity, korelasi, dan kesimpulan
/// tetap dari Core. Yang dilakukan di sini hanya mengelompokkan bukti per executor dan memilih teks tampilan.
/// </summary>
internal static partial class ResultBuilder
{
    /// <summary>Event yang menandakan struktur/perilaku executor (bukan sinyal tunggal biasa).</summary>
    private static readonly HashSet<string> ExecutorAnchors = new(StringComparer.Ordinal)
    {
        EventTypes.ExecutorBehaviorSuspected, EventTypes.ExecutorFolderFound, EventTypes.ExecutorFolderPattern,
        EventTypes.ExecutorScriptCaptured, EventTypes.SuspectedInjection,
    };

    /// <summary>Sinyal yang hanya ditempelkan ke executor yang sudah ada.</summary>
    private static readonly HashSet<string> ExecutorAttachments = new(StringComparer.Ordinal)
    {
        EventTypes.LocalIpcToRoblox, EventTypes.ProcessHandleToRoblox, EventTypes.OverlayOverRoblox,
        EventTypes.UnsignedUserProcess, EventTypes.ExecutableProvenance, EventTypes.RemoteThreadObserved,
        EventTypes.ProcessAccessObserved, EventTypes.HistoricalExecution, EventTypes.ExecutorScriptDeleted,
        EventTypes.PipeNearNewProcess,
    };

    [GeneratedRegex(@"https?://[^\s""'`<>\)\]\}⏎]+", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex UrlPattern();

    [GeneratedRegex(@"pid=(\d+)", RegexOptions.CultureInvariant)]
    private static partial Regex PidPattern();

    public static ScanResult Build(IReadOnlyList<ReportEvent> events, SessionResult? session, string mode, string? reportPath, bool simulation,
        int? infoCount = null, int? totalCount = null)
    {
        var findings = events.Where(e => e.IsFinding && !e.IsEnrichment).ToList();
        var high = findings.Count(e => e.Severity == Severity.High && e.Origin != EventOrigin.Historical);
        var review = findings.Count - high;
        var info = infoCount ?? events.Count(e => e.Severity == Severity.Info && !e.IsEnrichment);
        var executors = BuildExecutors(events);

        var verdict = session?.Conclusion switch
        {
            Conclusion.NoIndicatorsInScope => Verdict.Clean,
            Conclusion.Incomplete => Verdict.Incomplete,
            Conclusion.IndicationsToReview => high > 0 ? Verdict.Suspect : Verdict.NeedsReview,
            _ => high > 0 ? Verdict.Suspect : review > 0 ? Verdict.NeedsReview : Verdict.Clean,
        };

        var (headline, description, strong) = Describe(verdict, executors, high, review);
        var (sig, sigOk) = RobloxSignature(events);

        return new ScanResult
        {
            Verdict = verdict,
            Headline = headline,
            Description = description,
            DescriptionStrong = strong,
            High = high,
            Review = review,
            Info = info,
            TotalEvents = totalCount ?? events.Count(e => !e.IsEnrichment),
            Mode = mode,
            ReportPath = reportPath,
            ReportId = reportPath is null ? "-" : Path.GetFileNameWithoutExtension(EventText.FileName(reportPath) ?? reportPath),
            RobloxSignature = sig,
            RobloxSignatureOk = sigOk,
            ReportComplete = session?.ReportComplete ?? true,
            StopReason = session?.StopReason ?? "",
            Executors = executors,
            Findings = findings
                .OrderByDescending(e => e.Severity).ThenBy(e => e.Origin == EventOrigin.Historical).ThenBy(e => e.Timestamp)
                .Select(ToFinding).ToList(),
            Checks = BuildChecks(events, findings, executors),
            Simulation = simulation,
        };
    }

    private static (string, string, string?) Describe(Verdict verdict, List<ExecutorFinding> executors, int high, int review)
    {
        var main = executors.FirstOrDefault();
        switch (verdict)
        {
            case Verdict.Suspect:
                if (main is { IsRunning: true })
                    return ("SUSPECT", $"{main.Name} was running and interacting with Roblox during this scan.", main.Name);
                return ("SUSPECT", $"{high} high-risk finding{(high == 1 ? "" : "s")} need the admin's review.", null);
            case Verdict.NeedsReview:
                if (main is not null)
                    return ("NEEDS REVIEW", $"{main.Name} was found on this PC. Explain it to the admin.", main.Name);
                return ("NEEDS REVIEW", $"No executor found, but {review} thing{(review == 1 ? "" : "s")} should be explained to the admin.", null);
            case Verdict.Incomplete:
                return ("INCOMPLETE", "Some checks couldn't run. Nothing suspicious was found in what could be checked.", null);
            default:
                return ("CLEAN", "No executor, injection or tampering found. You're good to play.", "You're good to play.");
        }
    }

    // ---------- executors ----------

    private sealed class Group
    {
        public required string Key { get; init; }
        public string? Root { get; set; }
        public string? Image { get; set; }
        public int? Pid { get; set; }
        public bool Running { get; set; }
        public Severity Level { get; set; }
        public HashSet<char> Signals { get; } = [];
        public List<ReportEvent> Events { get; } = [];
    }

    private static List<ExecutorFinding> BuildExecutors(IReadOnlyList<ReportEvent> events)
    {
        var relevant = events.Where(e => !e.IsEnrichment && e.Origin != EventOrigin.CheckerSelf).ToList();
        var roots = relevant.Select(e => e.Get("executor_root")).Where(r => !string.IsNullOrEmpty(r)).Select(r => Norm(r!))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        var groups = new Dictionary<string, Group>(StringComparer.OrdinalIgnoreCase);

        string? KeyFor(ReportEvent e)
        {
            var root = e.Get("executor_root");
            if (!string.IsNullOrEmpty(root)) return "root:" + Norm(root);
            var image = ImageOf(e);
            if (image is null) return null;
            var under = roots.FirstOrDefault(r => image.StartsWith(r + "\\", StringComparison.OrdinalIgnoreCase) || image.StartsWith(r + "/", StringComparison.OrdinalIgnoreCase));
            return under is not null ? "root:" + under : "img:" + image;
        }

        // Pass 1: hanya anchor yang membuat grup. Sinyal tunggal (mis. overlay saja) tidak dijadikan "executor".
        foreach (var e in relevant.Where(e => ExecutorAnchors.Contains(e.EventType) && e.Severity >= Severity.Review || e.EventType == EventTypes.ExecutorBehaviorSuspected))
        {
            var key = KeyFor(e);
            if (key is null) continue;
            if (!groups.ContainsKey(key)) groups[key] = new Group { Key = key };
        }
        foreach (var e in relevant.Where(e => e.EventType == EventTypes.HistoricalExecution && e.Severity >= Severity.Review && !string.IsNullOrEmpty(e.Get("executor_root"))))
        {
            var key = KeyFor(e)!;
            if (!groups.ContainsKey(key)) groups[key] = new Group { Key = key };
        }
        if (groups.Count == 0) return [];

        // Pass 2: tempelkan semua bukti terkait.
        foreach (var e in relevant)
        {
            if (!ExecutorAnchors.Contains(e.EventType) && !ExecutorAttachments.Contains(e.EventType)) continue;
            var key = KeyFor(e);
            if (key is null || !groups.TryGetValue(key, out var g))
            {
                // Bukti per-image yang image-nya sudah tercatat di grup root.
                var image = ImageOf(e);
                g = image is null ? null : groups.Values.FirstOrDefault(x => string.Equals(x.Image, image, StringComparison.OrdinalIgnoreCase));
                if (g is null) continue;
            }
            Attach(g, e);
        }

        return groups.Values
            .Select(g => ToExecutor(g, events))
            .OrderByDescending(x => x.Level).ThenByDescending(x => x.IsRunning).ThenByDescending(x => x.Confidence)
            .ToList();
    }

    private static void Attach(Group g, ReportEvent e)
    {
        g.Events.Add(e);
        g.Root ??= e.Get("executor_root") is { Length: > 0 } r ? Norm(r) : null;
        if (e.Severity > g.Level && e.EventType != EventTypes.ExecutableProvenance) g.Level = e.Severity;

        var image = ImageOf(e);
        var actor = e.Get("actor");
        var live = e.Origin != EventOrigin.Historical && actor is not null && e.EventType != EventTypes.HistoricalExecution;
        if (image is not null && (g.Image is null || live && e.EventType == EventTypes.ExecutorBehaviorSuspected)) g.Image = image;
        if (live)
        {
            g.Running = true;
            if (g.Pid is null && actor is not null && PidPattern().Match(actor) is { Success: true } m &&
                int.TryParse(m.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var pid)) g.Pid = pid;
        }

        switch (e.EventType)
        {
            case EventTypes.ExecutorBehaviorSuspected:
                foreach (var part in (e.Get("signals") ?? "").Split(" + "))
                    if (part.Length > 1 && part[1] == ':') g.Signals.Add(part[0]);
                break;
            case EventTypes.LocalIpcToRoblox: g.Signals.Add('A'); break;
            case EventTypes.ExecutorFolderPattern or EventTypes.ExecutorFolderFound or EventTypes.ExecutorScriptCaptured: g.Signals.Add('B'); break;
            case EventTypes.SuspectedInjection or EventTypes.RemoteThreadObserved: g.Signals.Add('D'); break;
            case EventTypes.ProcessAccessObserved when e.Severity >= Severity.Review: g.Signals.Add('D'); break;
            case EventTypes.ProcessHandleToRoblox:
                g.Signals.Add(IsWrite(e.Get("rights")) ? 'D' : 'E');
                break;
            case EventTypes.OverlayOverRoblox when e.Severity >= Severity.Review: g.Signals.Add('U'); break;
            case EventTypes.UnsignedUserProcess: g.Signals.Add('C'); break;
            case EventTypes.ExecutableProvenance when e.Get("suspicious") == "yes": g.Signals.Add('C'); break;
        }
    }

    private static bool IsWrite(string? rights) =>
        rights is not null && (rights.Contains("WRITE", StringComparison.OrdinalIgnoreCase) ||
                               rights.Contains("CREATE_THREAD", StringComparison.OrdinalIgnoreCase) ||
                               rights.Contains("VM_OPERATION", StringComparison.OrdinalIgnoreCase));

    private static readonly (char Letter, string Label)[] SignalOrder =
    [
        ('D', "Memory write / thread"), ('E', "Memory read"), ('A', "Local IPC"), ('B', "Executor folder"),
        ('U', "Overlay"), ('C', "Unsigned / packed"),
    ];

    private static ExecutorFinding ToExecutor(Group g, IReadOnlyList<ReportEvent> all)
    {
        var name = DisplayName(g);
        var hidden = g.Events.Any(e => e.EventType == EventTypes.OverlayOverRoblox && e.Get("capture_hidden") == "yes");
        var signals = SignalOrder.Where(s => g.Signals.Contains(s.Letter))
            .Select(s => new SignalChip(s.Letter, s.Letter == 'U' && hidden ? "Overlay hidden from capture" : s.Label)).ToList();
        var behaviours = signals.Count(s => s.Letter != 'C');
        var confText = g.Level == Severity.High ? "High" : behaviours >= 2 ? "Medium" : "Low";
        var confidence = confText switch
        {
            "High" => signals.Count >= 4 ? 5 : 4,
            "Medium" => 3,
            _ => Math.Clamp(signals.Count, 1, 2),
        };

        var unsigned = g.Events.FirstOrDefault(e => e.EventType == EventTypes.UnsignedUserProcess);
        var prov = g.Events.FirstOrDefault(e => e.EventType == EventTypes.ExecutableProvenance && !string.IsNullOrEmpty(e.Get("signature")));
        var signature = unsigned?.Get("signature") ?? prov?.Get("signature");
        var packed = prov?.Get("packer") is { } p && p != "tidak terdeteksi";
        var history = g.Events.Where(e => e.EventType == EventTypes.HistoricalExecution).OrderByDescending(e => e.Get("last_run")).FirstOrDefault();

        var kind = g.Signals.Contains('D') ? "Injects into Roblox"
            : g.Signals.Contains('E') || g.Signals.Contains('U') ? "Reads Roblox memory / draws on screen"
            : g.Running ? "Running next to Roblox"
            : "Installed, not running";

        var sub = new List<string> { kind };
        if (g.Image is not null) sub.Add(EventText.FileName(g.Image)!);
        if (g.Pid is { } pid) sub.Add($"PID {pid.ToString(CultureInfo.InvariantCulture)}");
        if (signature is not null && !signature.StartsWith("Valid", StringComparison.OrdinalIgnoreCase)) sub.Add("unsigned" + (packed ? ", packed" : ""));
        if (!g.Running && history is not null) sub.Add("last run " + EventText.ShortTime(history.Get("last_run")));

        return new ExecutorFinding
        {
            Name = name,
            IsRunning = g.Running,
            Kind = kind,
            Image = g.Image,
            Pid = g.Pid,
            Level = g.Level,
            Signals = signals,
            Confidence = confidence,
            ConfidenceText = confText,
            Subtitle = string.Join(" · ", sub),
            Trail = BuildTrail(g, signature, all),
        };
    }

    private static List<TrailStep> BuildTrail(Group g, string? signature, IReadOnlyList<ReportEvent> all)
    {
        var steps = new List<TrailStep>();

        // 1. Asal download (Mark of the Web dari file pelaku / program di riwayat eksekusi).
        var origin = g.Events.FirstOrDefault(e => !string.IsNullOrEmpty(e.Get("downloaded_from")));
        if (origin is not null)
        {
            var file = EventText.FileName(origin.Get("path") ?? ImageOf(origin)) ?? "file";
            var facts = new List<(string, string, bool)>();
            if (origin.Get("created") is { } created) facts.Add(("Saved", EventText.ShortTime(created), false));
            if (origin.Get("motw_zone") is { } zone) facts.Add(("Zone", zone, false));
            if (origin.Get("download_referrer") is { Length: > 0 } referrer) facts.Add(("Referrer", referrer, false));
            steps.Add(new TrailStep(TrailKind.Download, "Downloaded from", file, origin.Get("downloaded_from"), facts));
        }
        else if (g.Image is not null || g.Root is not null)
        {
            steps.Add(new TrailStep(TrailKind.Download, "Downloaded from", "Not recorded (file has no download mark)", null, []));
        }

        // 2. Lokasi file yang berjalan / terpasang.
        var location = g.Image ?? g.Root;
        if (location is not null)
        {
            var facts = new List<(string, string, bool)>();
            var sha = g.Events.Select(e => e.Get("sha256")).FirstOrDefault(s => s is { Length: 64 });
            if (sha is not null) facts.Add(("SHA-256", $"{sha[..4]}…{sha[^4..]}".ToLowerInvariant(), false));
            if (signature is not null) facts.Add(("Signature", signature.StartsWith("Valid", StringComparison.OrdinalIgnoreCase) ? signature : signature == "NotSigned" ? "None" : signature,
                !signature.StartsWith("Valid", StringComparison.OrdinalIgnoreCase)));
            var started = g.Events.Select(e => e.Get("started")).FirstOrDefault(s => s is not null);
            if (started is not null) facts.Add(("Started", EventText.ShortTime(started), false));
            if (g.Image is null && g.Events.FirstOrDefault(e => e.Get("markers") is not null)?.Get("markers") is { } markers) facts.Add(("Folders", markers, false));
            steps.Add(new TrailStep(TrailKind.Location, g.Running ? "Installed & running from" : "Installed at", location, null, facts));
        }

        // 3. Script yang di-load (URL dari isi script yang disalin checker atau preview di laporan).
        var scripts = g.Events.Where(e => e.EventType == EventTypes.ExecutorScriptCaptured).ToList();
        if (scripts.Count > 0)
        {
            var hits = new List<(string Script, string Url, bool Loadstring)>();
            foreach (var s in scripts)
            {
                var text = ScriptText(s);
                var loadstring = text.Contains("loadstring", StringComparison.OrdinalIgnoreCase) && text.Contains("HttpGet", StringComparison.OrdinalIgnoreCase);
                foreach (Match m in UrlPattern().Matches(text))
                    hits.Add((s.Get("relative") ?? EventText.FileName(s.Get("path")) ?? "script", m.Value.TrimEnd('.', ',', ';'), loadstring));
            }
            var distinct = hits.DistinctBy(h => h.Url, StringComparer.OrdinalIgnoreCase).ToList();
            if (distinct.Count > 0)
            {
                var first = distinct.FirstOrDefault(h => h.Loadstring) is { Url: not null } ls && ls.Script is not null ? ls : distinct[0];
                var facts = new List<(string, string, bool)>();
                if (first.Loadstring) facts.Add(("Pattern", "loadstring(game:HttpGet(…))", false));
                var more = distinct.Count - 1;
                facts.Add(("Scripts", $"{scripts.Count.ToString(CultureInfo.InvariantCulture)} found" + (more > 0 ? $" · +{more.ToString(CultureInfo.InvariantCulture)} more URL{(more == 1 ? "" : "s")}" : ""), false));
                steps.Add(new TrailStep(TrailKind.Script, "Script loads from", first.Script + " →", first.Url, facts, "REMOTE"));
            }
            else
            {
                var names = string.Join(", ", scripts.Select(s => s.Get("relative") ?? EventText.FileName(s.Get("path"))).Distinct().Take(3));
                steps.Add(new TrailStep(TrailKind.Script, "Saved scripts", names, null,
                    [("Scripts", $"{scripts.Count.ToString(CultureInfo.InvariantCulture)} found · no remote URL inside", false)]));
            }
        }

        // 4. URL dari log Roblox (output/error script executor), kalau script yang disalin tidak memuat URL.
        if (!steps.Any(s => s.Kind == TrailKind.Script && s.Url is not null) &&
            all.Where(e => e.EventType == EventTypes.RobloxLogExecutorTrace && !string.IsNullOrEmpty(e.Get("url")))
               .OrderByDescending(e => e.Get("line_time"), StringComparer.Ordinal).FirstOrDefault() is { } log)
        {
            var facts = new List<(string, string, bool)>();
            if (log.Get("apis")?.Contains("loadstring", StringComparison.OrdinalIgnoreCase) == true) facts.Add(("Pattern", "loadstring(game:HttpGet(…))", false));
            facts.Add(("Seen", EventText.ShortTime(log.Get("line_time")) + " · " + (log.Get("log_file") ?? "Roblox log"), false));
            steps.Add(new TrailStep(TrailKind.Script, "Script loaded from (Roblox log)", "Roblox log →", log.Get("url"), facts, "REMOTE"));
        }
        return steps;
    }

    /// <summary>Isi script dari salinan checker (folder _scripts di samping laporan); kalau tidak ada, preview di laporan.</summary>
    private static string ScriptText(ReportEvent s)
    {
        var preview = s.Get("preview") ?? "";
        var vault = s.Get("vault_file");
        if (string.IsNullOrEmpty(vault)) return preview;
        try
        {
            var path = Environment.ExpandEnvironmentVariables(vault);
            if (!File.Exists(path)) return preview;
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var buffer = new byte[Math.Min(stream.Length, 256 * 1024)];
            var read = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            return System.Text.Encoding.UTF8.GetString(buffer, 0, read) + "\n" + preview;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return preview;
        }
    }

    private static string DisplayName(Group g)
    {
        var raw = g.Root is not null ? EventText.FileName(g.Root) : EventText.FileName(g.Image);
        raw ??= "Unknown executor";
        var name = Path.GetFileNameWithoutExtension(raw);
        foreach (var suffix in new[] { "Bootstrapper", "Launcher", "Installer", "Setup", "_x64", "-x64" })
            if (name.Length > suffix.Length + 2 && name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                name = name[..^suffix.Length].TrimEnd(' ', '-', '_', '.');
        return name.Length == 0 ? raw : char.ToUpperInvariant(name[0]) + name[1..];
    }

    private static string? ImageOf(ReportEvent e) =>
        e.Get("actor_image") is { Length: > 0 } a ? a
        : e.EventType is EventTypes.HistoricalExecution or EventTypes.UnsignedUserProcess or EventTypes.ExecutableProvenance ? e.Get("path")
        : null;

    private static string Norm(string path) => path.TrimEnd('\\', '/');

    // ---------- findings ----------

    private static FindingItem ToFinding(ReportEvent e)
    {
        var skip = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "note", "preview", "subject", "actor", "ex_style" };
        var details = new List<(string, string)> { ("Type", e.EventType) };
        foreach (var kv in e.Evidence)
        {
            if (skip.Contains(kv.Key) || kv.Key.EndsWith("_event", StringComparison.Ordinal) || string.IsNullOrWhiteSpace(kv.Value)) continue;
            details.Add((Label(kv.Key), kv.Value));
            if (details.Count >= 8) break;
        }
        details.Add(("Event", $"{e.EventId} · {e.Timestamp.ToLocalTime().ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture)}"));

        return new FindingItem
        {
            Severity = e.Severity,
            EventId = e.EventId,
            EventType = e.EventType,
            Title = EventText.Title(e.EventType),
            Why = EventText.Why(e),
            Historical = e.Origin == EventOrigin.Historical,
            Time = e.Timestamp,
            Details = details,
            CheckerNote = e.Interpretation,
            Hint = EventText.Hint(e),
        };
    }

    private static string Label(string key)
    {
        var s = key.Replace('_', ' ');
        return char.ToUpperInvariant(s[0]) + s[1..];
    }

    // ---------- checks ----------

    private static List<CheckTile> BuildChecks(IReadOnlyList<ReportEvent> events, List<ReportEvent> findings, List<ExecutorFinding> executors)
    {
        var features = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var e in events.Where(e => e.EventType == EventTypes.FeatureStatus))
            if (e.Get("feature") is { } f) features[f] = e.Get("status") ?? "";

        bool Unavailable(params string[] names) => names.Length > 0 && names.All(n =>
            !features.TryGetValue(n, out var s) || s.StartsWith("unavailable", StringComparison.Ordinal) || s.StartsWith("off", StringComparison.Ordinal));

        int Count(Func<ReportEvent, bool> predicate) => findings.Count(predicate);

        CheckTile Tile(string key, string title, int flagged, string pass, string flag, string[] feature)
        {
            if (flagged > 0) return new CheckTile(key, title, CheckState.Flag, flag.Replace("{n}", flagged.ToString(CultureInfo.InvariantCulture)));
            if (feature.Length > 0 && Unavailable(feature)) return new CheckTile(key, title, CheckState.NotAvailable, "Not available on this PC");
            return new CheckTile(key, title, CheckState.Pass, pass);
        }

        var drivers = events.Where(e => e.EventType == EventTypes.FeatureStatus && e.Get("feature") == "driver_check").Select(e => e.Get("status")).LastOrDefault();
        var robloxTypes = new HashSet<string>(StringComparer.Ordinal)
        {
            EventTypes.FileCreated, EventTypes.FileChanged, EventTypes.FileDeleted, EventTypes.FileRenamed, EventTypes.FileIdentity,
            EventTypes.RobloxDirForeignBinary, EventTypes.ProcessTamperingObserved, "INTEGRITY_MISMATCH",
        };
        var memoryTypes = new HashSet<string>(StringComparer.Ordinal)
        {
            EventTypes.ProcessHandleToRoblox, EventTypes.ProcessAccessObserved, EventTypes.RemoteThreadObserved,
            EventTypes.SuspectedInjection, EventTypes.ImageLoadObserved, EventTypes.RobloxThreadUnbackedStart,
        };
        var networkTypes = new HashSet<string>(StringComparer.Ordinal)
        {
            EventTypes.HostsRobloxEntry, EventTypes.SystemProxyConfigured, EventTypes.InterceptionRootCert, EventTypes.NetworkTrafficTool,
        };
        var driverTypes = new HashSet<string>(StringComparer.Ordinal)
        {
            EventTypes.SuspiciousDriver, EventTypes.DriverChangeDuringSession, EventTypes.DriverLoadObserved, EventTypes.CodeIntegrityStatus,
        };
        var liveTypes = new HashSet<string>(StringComparer.Ordinal)
        {
            EventTypes.LocalIpcToRoblox, EventTypes.UnsignedUserProcess, EventTypes.ExecutorBehaviorSuspected,
            EventTypes.PipeCreated, EventTypes.PipeConnected, EventTypes.ProcessCreateObserved, EventTypes.PipeNearNewProcess,
        };
        var coverage = events.LastOrDefault(e => e.EventType == EventTypes.SessionCoverage);

        return
        [
            Tile("executors", "Executors", executors.Count, "No executor running or installed", "{n} found", ["executor_signals"]),
            Tile("scripts", "Loaders & scripts",
                Count(e => e.EventType is EventTypes.ExecutorFolderFound or EventTypes.ExecutorFolderPattern or EventTypes.ExecutorScriptCaptured
                    or EventTypes.RobloxLogExecutorTrace),
                "No autoexec / workspace folders", "{n} finding(s)", ["executor_folder_scan"]),
            Tile("integrity", "Roblox integrity", Count(e => robloxTypes.Contains(e.EventType)),
                "Roblox files unchanged", "{n} change(s) to review", ["file_monitor"]),
            Tile("memory", "Memory access", Count(e => memoryTypes.Contains(e.EventType)),
                "No foreign write handles", "{n} finding(s)", []),
            Tile("overlays", "Overlays", Count(e => e.EventType == EventTypes.OverlayOverRoblox),
                "No unsigned overlay on Roblox", "{n} overlay(s)", ["overlay_check"]),
            Tile("drivers", "Drivers", Count(e => driverTypes.Contains(e.EventType)),
                drivers is not null && drivers.StartsWith("active", StringComparison.Ordinal) ? "All loaded drivers look normal" : "No suspicious driver",
                "{n} finding(s)", ["driver_check"]),
            Tile("history", "Run history", Count(e => e.EventType == EventTypes.HistoricalExecution || e.Origin == EventOrigin.Historical),
                "No executor launched recently", "{n} entr(ies)", ["execution_history"]),
            Tile("live", "Live monitoring", Count(e => liveTypes.Contains(e.EventType)),
                "No injection pattern during scan", "{n} finding(s)", []),
            Tile("network", "Network", Count(e => networkTypes.Contains(e.EventType)),
                "No proxy, interception or lag tool", "{n} finding(s)", ["network_checks"]),
            UptimeTile(Count(e => e.EventType == EventTypes.CheckerStalled), coverage),
        ];
    }

    /// <summary>Checker tidak pernah berhenti + berapa lama Roblox benar-benar dipantau (SESSION_COVERAGE).</summary>
    private static CheckTile UptimeTile(int stalls, ReportEvent? coverage)
    {
        if (stalls > 0) return new CheckTile("uptime", "Checker uptime", CheckState.Flag, $"Paused {stalls}x during the scan");
        var watched = long.TryParse(coverage?.Get("roblox_watched_seconds"), NumberStyles.None, CultureInfo.InvariantCulture, out var w) ? w : -1;
        var detail = watched switch
        {
            < 0 => "Never paused",
            0 => "Never paused · Roblox not watched",
            _ => $"Never paused · Roblox watched {FormatSeconds(watched)}",
        };
        return new CheckTile("uptime", "Checker uptime", CheckState.Pass, detail);
    }

    internal static string FormatSeconds(long seconds) =>
        seconds >= 3600 ? $"{seconds / 3600}h {seconds % 3600 / 60:00}m" : $"{seconds / 60}:{seconds % 60:00}";

    private static (string Text, bool Ok) RobloxSignature(IReadOnlyList<ReportEvent> events)
    {
        foreach (var e in events)
        {
            if (!e.IsEnrichment) continue;
            var path = e.Get("path") ?? e.Get("subject_image");
            if (path is null || !path.EndsWith("RobloxPlayerBeta.exe", StringComparison.OrdinalIgnoreCase)) continue;
            var sig = e.Get("signature");
            if (string.IsNullOrEmpty(sig) || sig == "Unavailable") continue;
            return sig.StartsWith("Valid", StringComparison.OrdinalIgnoreCase) ? ("signature valid", true) : ("signature " + sig, false);
        }
        return ("not verified", false);
    }
}
