using RobloxChecker.Core.Model;

namespace RobloxChecker.Gui.Services;

/// <summary>Teks tampilan (bahasa Inggris) per tipe event. Hanya presentasi; tidak memengaruhi severity.</summary>
internal static class EventText
{
    private static readonly Dictionary<string, string> Titles = new(StringComparer.Ordinal)
    {
        [EventTypes.ExecutorBehaviorSuspected] = "Executor behaviour suspected",
        [EventTypes.SuspectedInjection] = "Suspected injection",
        [EventTypes.RemoteThreadObserved] = "Remote thread created in Roblox",
        [EventTypes.ProcessAccessObserved] = "Process opened Roblox with write access",
        [EventTypes.ProcessHandleToRoblox] = "Memory handle to Roblox",
        [EventTypes.ProcessTamperingObserved] = "Roblox process tampering",
        [EventTypes.LocalIpcToRoblox] = "Local connection to Roblox",
        [EventTypes.ExecutorFolderPattern] = "Running from an executor folder",
        [EventTypes.ExecutorFolderFound] = "Executor folder found",
        [EventTypes.ExecutorScriptCaptured] = "Executor script found",
        [EventTypes.ExecutorScriptDeleted] = "Executor script deleted",
        [EventTypes.UnsignedUserProcess] = "Unsigned program near Roblox",
        [EventTypes.ExecutableProvenance] = "Program origin",
        [EventTypes.OverlayOverRoblox] = "Overlay drawn over Roblox",
        [EventTypes.RobloxDirForeignBinary] = "Foreign file in Roblox folder",
        [EventTypes.HistoricalExecution] = "Program run history",
        [EventTypes.SuspiciousDriver] = "Suspicious driver",
        [EventTypes.DriverChangeDuringSession] = "Driver changed during scan",
        [EventTypes.DriverLoadObserved] = "Driver loaded during scan",
        [EventTypes.CodeIntegrityStatus] = "Windows code integrity weakened",
        [EventTypes.SecureBootStatus] = "Secure Boot status",
        [EventTypes.RobloxLogExecutorTrace] = "Executor functions in Roblox log",
        [EventTypes.HostsRobloxEntry] = "Roblox domains redirected in hosts file",
        [EventTypes.FileCreated] = "File created in Roblox folder",
        [EventTypes.FileChanged] = "File changed in Roblox folder",
        [EventTypes.FileDeleted] = "File deleted in Roblox folder",
        [EventTypes.FileRenamed] = "File renamed in Roblox folder",
        [EventTypes.FileIdentity] = "File content changed",
        [EventTypes.ImageLoadObserved] = "Module loaded into Roblox",
        [EventTypes.ModuleSeen] = "Module in Roblox process",
        [EventTypes.PipeCreated] = "Named pipe created",
        [EventTypes.PipeConnected] = "Named pipe connected",
        [EventTypes.NetworkConnectionObserved] = "Network connection",
        [EventTypes.ProcessCreateObserved] = "Process started by Roblox",
        [EventTypes.AutorunRelated] = "Startup entry related to a finding",
        [EventTypes.MemoryMapSummary] = "Roblox memory layout",
        ["INTEGRITY_MISMATCH"] = "Roblox file differs from trusted baseline",
    };

    private static readonly Dictionary<string, string> Hints = new(StringComparer.Ordinal)
    {
        [EventTypes.FileChanged] = "Launchers like Bloxstrap/Fishstrap, Roblox updates and antivirus can also do this.",
        [EventTypes.FileCreated] = "Launchers like Bloxstrap/Fishstrap, Roblox updates and antivirus can also do this.",
        [EventTypes.OverlayOverRoblox] = "Crosshair apps, FPS counters and recording tools also draw overlays.",
        [EventTypes.ProcessHandleToRoblox] = "Antivirus, overlays and task managers can also hold handles like this.",
        [EventTypes.ProcessAccessObserved] = "Antivirus, overlays and task managers can also request this access.",
        [EventTypes.UnsignedUserProcess] = "Many legitimate small tools are unsigned.",
        [EventTypes.HistoricalExecution] = "A program that ran before is not proof it was used to cheat.",
        [EventTypes.SuspiciousDriver] = "Some hardware tools install unsigned drivers.",
        [EventTypes.RobloxLogExecutorTrace] = "Normal game scripts cannot call these functions. A game's anti-exploit script that prints them can.",
        [EventTypes.HostsRobloxEntry] = "Leftovers from old tools or aggressive ad blockers can also add these entries.",
    };

    public static string Title(string eventType) =>
        Titles.TryGetValue(eventType, out var t) ? t : Humanize(eventType);

    public static string? Hint(string eventType) => Hints.GetValueOrDefault(eventType);

    /// <summary>Hint per event: overlay yang disembunyikan dari capture tidak diberi alasan "crosshair juga begini".</summary>
    public static string? Hint(ReportEvent e) =>
        e.EventType == EventTypes.OverlayOverRoblox && e.Get("capture_hidden") == "yes"
            ? "Hidden from screen share: the admin cannot see what this window draws. Normal crosshair/FPS overlays do not hide."
            : Hint(e.EventType);

    /// <summary>Ringkasan satu baris: program/file yang terlibat.</summary>
    public static string Why(ReportEvent e)
    {
        var actor = e.Get("actor_name") ?? FileName(e.Get("actor_image"));
        switch (e.EventType)
        {
            case EventTypes.ExecutorBehaviorSuspected:
                return $"{actor ?? "A program"} shows several executor signals: {SignalLetters(e.Get("signals"))}";
            case EventTypes.SuspectedInjection or EventTypes.RemoteThreadObserved:
                return $"Remote thread + write access from {actor ?? "another process"}";
            case EventTypes.ProcessHandleToRoblox:
                return $"{actor ?? "A process"} holds {e.Get("rights") ?? "access"} on Roblox";
            case EventTypes.OverlayOverRoblox:
                return e.Get("capture_hidden") == "yes"
                    ? $"Window hidden from screen share, owned by {actor ?? "another app"}"
                    : $"Topmost transparent window owned by {actor ?? "another app"}";
            case EventTypes.RobloxLogExecutorTrace:
                return $"{e.Get("apis")} · {ShortTime(e.Get("line_time"))} ({e.Get("log_file")})";
            case EventTypes.HostsRobloxEntry:
                return $"{e.Get("count")} entr{(e.Get("count") == "1" ? "y" : "ies")}: {e.Get("entries")}";
            case EventTypes.LocalIpcToRoblox:
                return $"{actor ?? "A process"} talks to Roblox over localhost";
            case EventTypes.ExecutorFolderFound or EventTypes.ExecutorFolderPattern:
                return $"{e.Get("executor_root") ?? e.Get("actor_image")} ({e.Get("markers")})";
            case EventTypes.ExecutorScriptCaptured:
                return $"{e.Get("relative") ?? FileName(e.Get("path"))} in {e.Get("executor_root")}";
            case EventTypes.HistoricalExecution:
                return $"{FileName(e.Get("path"))} · last run {ShortTime(e.Get("last_run"))} ({e.Get("sources")})";
            case EventTypes.UnsignedUserProcess:
                return $"{e.Get("name") ?? FileName(e.Get("actor_image"))} · signature {e.Get("signature") ?? "none"}";
        }
        return actor ?? FileName(e.Get("path")) ?? e.Get("driver") ?? e.Get("name") ?? e.Get("image_loaded") ?? e.Source;
    }

    public static string SignalLetters(string? signals)
    {
        if (string.IsNullOrEmpty(signals)) return "-";
        var letters = signals.Split(" + ").Select(s => s.Length > 1 && s[1] == ':' ? s[..1] : s);
        return string.Join(" + ", letters);
    }

    public static string? FileName(string? path)
    {
        if (string.IsNullOrEmpty(path)) return null;
        var i = path.LastIndexOfAny(['\\', '/']);
        return i >= 0 && i < path.Length - 1 ? path[(i + 1)..] : path;
    }

    public static string ShortTime(string? iso) =>
        DateTimeOffset.TryParse(iso, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out var t)
            ? t.ToLocalTime().ToString("dd MMM HH:mm", System.Globalization.CultureInfo.InvariantCulture)
            : iso ?? "?";

    private static string Humanize(string eventType)
    {
        var s = eventType.Replace('_', ' ').ToLowerInvariant();
        return s.Length == 0 ? s : char.ToUpperInvariant(s[0]) + s[1..];
    }
}
