using System.Globalization;

namespace RobloxChecker.Core.Model;

/// <summary>
/// INFO: konteks/observasi netral. REVIEW: perlu ditinjau manusia, ada penjelasan sah yang umum.
/// HIGH: bukti kuat yang memenuhi aturan terdokumentasi. HIGH tetap BUKAN "cheater confirmed".
/// </summary>
public enum Severity { Info = 0, Review = 1, High = 2 }

public enum EventOrigin { Live, Historical, Simulation, CheckerSelf }

/// <summary>Coverage = tentang cakupan pemeriksaan (gap, unavailable), bukan indikasi.</summary>
public enum EventCategory { Session, Coverage, Observation, Interpretation, Enrichment }

public enum ProbeStatus { Ok, AccessDenied, NotFound, Unavailable, Error }

/// <summary>Hasil pemeriksaan. Kalau gagal, Api dan ErrorCode dicatat apa adanya; penyebabnya tidak ditebak.</summary>
public sealed record ProbeResult<T>(T? Value, ProbeStatus Status, string? Detail = null, string? Api = null, int? ErrorCode = null)
{
    public static ProbeResult<T> Ok(T value) => new(value, ProbeStatus.Ok);
    public static ProbeResult<T> Fail(ProbeStatus status, string? detail, string? api = null, int? errorCode = null) =>
        new(default, status, detail, api, errorCode);
}

/// <summary>Identitas proses: ProcessGuid (Sysmon) bila ada, selain itu PID + waktu mulai. PID saja tidak cukup.</summary>
public sealed record ProcessIdentity(int Pid, DateTimeOffset? StartTime, string? ProcessGuid = null)
{
    public string Key => !string.IsNullOrEmpty(ProcessGuid)
        ? "guid:" + ProcessGuid
        : $"pid:{Pid}@{StartTime?.UtcTicks.ToString(CultureInfo.InvariantCulture) ?? "unknown"}";

    public override string ToString()
    {
        var start = StartTime is { } s ? Time.Iso(s) : "unknown";
        return string.IsNullOrEmpty(ProcessGuid) ? $"pid={Pid},start={start}" : $"pid={Pid},start={start},guid={ProcessGuid}";
    }
}

public sealed class Observation
{
    public required string EventType { get; init; }
    public required string Source { get; init; }
    public required DateTimeOffset EventTime { get; init; }
    public DateTimeOffset ReceivedTime { get; init; } = DateTimeOffset.Now;
    public EventOrigin Origin { get; set; } = EventOrigin.Live;
    public EventCategory Category { get; init; } = EventCategory.Observation;

    /// <summary>Proses yang menjadi subjek/target (mis. Roblox).</summary>
    public ProcessIdentity? Subject { get; init; }
    public string? SubjectImage { get; init; }

    /// <summary>Proses pelaku (mis. sumber CreateRemoteThread).</summary>
    public ProcessIdentity? Actor { get; init; }
    public string? ActorImage { get; init; }

    public List<KeyValuePair<string, string>> Evidence { get; } = new();

    /// <summary>Kalau diisi, baris ini adalah enrichment untuk EventId tersebut.</summary>
    public string? EnrichesEventId { get; init; }

    public Severity? SeverityOverride { get; init; }
    public string? InterpretationOverride { get; init; }

    /// <summary>File yang perlu di-hash sebagai enrichment setelah observasi ditulis.</summary>
    public string? HashPath { get; init; }
    public HashPurpose HashPurpose { get; init; } = HashPurpose.None;

    /// <summary>Diisi processor.</summary>
    public string? EventId { get; set; }

    public Observation With(string key, string? value)
    {
        if (value is not null) Evidence.Add(new(key, value));
        return this;
    }

    public string? Get(string key)
    {
        foreach (var kv in Evidence)
            if (string.Equals(kv.Key, key, StringComparison.OrdinalIgnoreCase)) return kv.Value;
        return null;
    }
}

public enum HashPurpose { None, Snapshot, FileChange, ProcessImage, Module, Indicator }

public static class Time
{
    public static string Iso(DateTimeOffset t) =>
        t.ToLocalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fffzzz", CultureInfo.InvariantCulture);
}

public static class EventTypes
{
    public const string SessionStart = "SESSION_START";
    public const string SessionScope = "SESSION_SCOPE";
    public const string FeatureStatus = "FEATURE_STATUS";
    public const string SessionStop = "SESSION_STOP";
    public const string ConfigWarning = "CONFIG_WARNING";
    public const string IndicatorsLoaded = "INDICATORS_LOADED";
    public const string IndicatorRejected = "INDICATOR_REJECTED";
    public const string BaselineStatus = "BASELINE_STATUS";

    public const string CheckUnavailable = "CHECK_UNAVAILABLE";
    public const string MonitoringGap = "MONITORING_GAP";
    public const string ResourceStats = "RESOURCE_STATS";
    public const string ResourceThrottle = "RESOURCE_THROTTLE";
    public const string FeatureDisabled = "FEATURE_DISABLED";
    public const string Repeat = "REPEAT_SUMMARY";

    public const string RobloxInstallFound = "ROBLOX_INSTALL_FOUND";
    public const string ProcessSeen = "PROCESS_SEEN";
    public const string ProcessExited = "PROCESS_EXITED";
    public const string ProcessIdentityInfo = "PROCESS_FILE_IDENTITY";
    public const string ModuleSnapshot = "MODULE_SNAPSHOT";
    public const string ModuleSeen = "MODULE_SEEN";
    public const string ModuleUnloaded = "MODULE_UNLOADED";
    public const string ModuleIdentity = "MODULE_FILE_IDENTITY";

    public const string FileSnapshot = "FILE_SNAPSHOT";
    public const string FileCreated = "FILE_CREATED";
    public const string FileChanged = "FILE_CHANGED";
    public const string FileDeleted = "FILE_DELETED";
    public const string FileRenamed = "FILE_RENAMED";
    public const string FileIdentity = "FILE_IDENTITY";
    public const string RobloxUpdateDetected = "ROBLOX_UPDATE_DETECTED";

    public const string ProcessCreateObserved = "PROCESS_CREATE_OBSERVED";
    public const string ProcessTerminateObserved = "PROCESS_TERMINATE_OBSERVED";
    public const string ImageLoadObserved = "IMAGE_LOAD_OBSERVED";
    public const string RemoteThreadObserved = "REMOTE_THREAD_OBSERVED";
    public const string ProcessAccessObserved = "PROCESS_ACCESS_OBSERVED";
    public const string ProcessTamperingObserved = "PROCESS_TAMPERING_OBSERVED";
    public const string DriverLoadObserved = "DRIVER_LOAD_OBSERVED";
    public const string PipeCreated = "PIPE_CREATED";
    public const string PipeConnected = "PIPE_CONNECTED";
    public const string NetworkConnectionObserved = "NETWORK_CONNECTION_OBSERVED";
    public const string HistoricalCoverage = "HISTORICAL_COVERAGE";

    public const string SuspectedInjection = "SUSPECTED_INJECTION";
    public const string AutorunRelated = "AUTORUN_RELATED";
    public const string MemoryMapSummary = "MEMORY_MAP_SUMMARY";

    // Sinyal perilaku executor (tidak bergantung nama program).
    public const string LocalIpcToRoblox = "LOCAL_IPC_TO_ROBLOX";
    public const string ExecutorFolderPattern = "EXECUTOR_FOLDER_PATTERN";
    public const string UnsignedUserProcess = "UNSIGNED_USER_PROCESS";
    public const string ProcessHandleToRoblox = "PROCESS_HANDLE_TO_ROBLOX";
    public const string OverlayOverRoblox = "OVERLAY_OVER_ROBLOX";
    public const string ExecutableProvenance = "EXECUTABLE_PROVENANCE";
    public const string RobloxDirForeignBinary = "ROBLOX_DIR_FOREIGN_BINARY";
    public const string ExecutorFolderFound = "EXECUTOR_FOLDER_FOUND";
    public const string HistoricalExecution = "HISTORICAL_EXECUTION";
    public const string RobloxLogExecutorTrace = "ROBLOX_LOG_EXECUTOR_TRACE";

    // Kernel / integritas sistem.
    public const string SuspiciousDriver = "SUSPICIOUS_DRIVER";
    public const string DriverChangeDuringSession = "DRIVER_CHANGE_DURING_SESSION";
    public const string CodeIntegrityStatus = "CODE_INTEGRITY_STATUS";
    public const string SecureBootStatus = "SECURE_BOOT_STATUS";
    public const string HostsRobloxEntry = "HOSTS_ROBLOX_ENTRY";
    public const string ExecutorBehaviorSuspected = "EXECUTOR_BEHAVIOR_SUSPECTED";
    public const string ExecutorScriptCaptured = "EXECUTOR_SCRIPT_CAPTURED";
    public const string ExecutorScriptDeleted = "EXECUTOR_SCRIPT_DELETED";
    public const string RobloxThreadUnbackedStart = "ROBLOX_THREAD_UNBACKED_START";
    public const string PipeNearNewProcess = "PIPE_NEAR_NEW_PROCESS";

    // Manipulasi jaringan / lalu lintas ke Roblox.
    public const string SystemProxyConfigured = "SYSTEM_PROXY_CONFIGURED";
    public const string InterceptionRootCert = "INTERCEPTION_ROOT_CERT";
    public const string NetworkTrafficTool = "NETWORK_TRAFFIC_TOOL";
    public const string VpnAdapterPresent = "VPN_ADAPTER_PRESENT";

    // Kesehatan checker sendiri.
    public const string CheckerStalled = "CHECKER_STALLED";
    public const string SessionCoverage = "SESSION_COVERAGE";
}
