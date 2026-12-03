using System.Text.Json;
using System.Text.Json.Serialization;

namespace RobloxChecker.Core.Config;

public enum CheckerMode { Basic, Enhanced, Advanced }

/// <summary>Semua parameter resource dan cakupan. Nilai di luar batas dijepit ke batas wajar dan dicatat.</summary>
public sealed class CheckerConfig
{
    public int ProcessReconcileSeconds { get; set; } = 10;
    public int ModuleRecheckSeconds { get; set; } = 30;
    public int MemoryScanIntervalSeconds { get; set; } = 300;
    public int MemoryScanMaxDurationMs { get; set; } = 2000;
    public int MemoryScanMaxRegions { get; set; } = 200_000;
    public int CorrelationWindowSeconds { get; set; } = 120;
    public int LateEventToleranceSeconds { get; set; } = 30;
    public int DedupWindowSeconds { get; set; } = 60;
    public int DedupMaxEntries { get; set; } = 2048;
    public int CorrelationMaxEntries { get; set; } = 4096;
    public int EventQueueCapacity { get; set; } = 4096;
    public int HashQueueCapacity { get; set; } = 256;
    public int HashCacheMaxEntries { get; set; } = 1024;
    public int HashCacheTtlMinutes { get; set; } = 60;
    public int HashDebounceMs { get; set; } = 2000;
    public int MaxFieldLength { get; set; } = 512;
    public int ReportMaxMiB { get; set; } = 50;
    public int FlushIntervalMs { get; set; } = 1000;
    public int ResourceSampleSeconds { get; set; } = 5;
    public int ResourceLogSeconds { get; set; } = 60;
    public double CpuSoftLimitPercent { get; set; } = 3.0;
    public int MemorySoftLimitMiB { get; set; } = 150;
    public int MemoryHardLimitMiB { get; set; } = 250;
    public int HistoricalLookbackHours { get; set; } = 24;
    public int HistoricalMaxScanned { get; set; } = 20_000;
    public int HistoricalMaxKept { get; set; } = 500;
    public int SysmonMaxEventsPerSecond { get; set; } = 500;
    public int MaxWatchedVersionDirs { get; set; } = 4;
    public int MaxModulesPerProcess { get; set; } = 2048;
    public int MaxAutorunLookups { get; set; } = 50;
    public int ShutdownDrainTimeoutMs { get; set; } = 3000;
    public bool RedactUserProfile { get; set; } = true;

    /// <summary>Sinyal executor tanpa admin: koneksi localhost ke Roblox, pola folder executor, proses unsigned baru.</summary>
    public bool ExecutorSignals { get; set; } = true;
    /// <summary>Salin isi file script dari folder yang cocok pola executor ke folder bukti di samping laporan.</summary>
    public bool CaptureExecutorScripts { get; set; } = true;
    public List<string> ExecutorScriptExtensions { get; set; } = [".lua", ".luau", ".txt"];
    public int ExecutorScriptMaxKiB { get; set; } = 512;
    public int ExecutorScriptMaxFiles { get; set; } = 1000;
    public int ExecutorScriptVaultMaxMiB { get; set; } = 64;
    public int ExecutorScriptScanDepth { get; set; } = 5;
    public int ExecutorMaxRoots { get; set; } = 8;
    /// <summary>Jendela overlay (topmost + layered/transparan) dari proses lain di atas jendela Roblox.</summary>
    public bool OverlayCheck { get; set; } = true;
    /// <summary>Tick cepat untuk scan tabel handle selama burst (setelah Roblox mulai / proses baru muncul).</summary>
    public int FastTickSeconds { get; set; } = 2;
    public int HandleBurstSeconds { get; set; } = 120;
    /// <summary>Folder versi Roblox, folder executor di folder pengguna, driver, Code Integrity, named pipe.</summary>
    public bool EnvironmentChecks { get; set; } = true;
    /// <summary>Jejak eksekusi Windows (UserAssist, BAM, Compatibility Assistant), difilter ketat (lihat docs/RULES.md).</summary>
    public bool ExecutionHistory { get; set; } = true;
    /// <summary>Log client Roblox dicari nama fungsi khusus executor (getgenv, hookfunction, loadstring(game:HttpGet)...).</summary>
    public bool RobloxLogCheck { get; set; } = true;
    /// <summary>Alamat awal thread di proses Roblox: thread yang mulai di memori tanpa file modul (manual map/inject).</summary>
    public bool ThreadStartCheck { get; set; } = true;
    /// <summary>Proxy sistem, root certificate alat penyadap, driver pengatur lalu lintas (lag switch), adapter VPN.</summary>
    public bool NetworkChecks { get; set; } = true;
    /// <summary>Loop pemeriksaan dianggap macet kalau jeda antar-rekonsiliasi melebihi kelipatan ProcessReconcileSeconds ini.</summary>
    public int StallFactor { get; set; } = 3;

    public List<string> RobloxProcessNames { get; set; } =
        ["RobloxPlayerBeta.exe", "RobloxStudioBeta.exe", "RobloxPlayerLauncher.exe", "RobloxCrashHandler.exe", "Windows10Universal.exe"];

    /// <summary>Folder induk "Versions". Variabel lingkungan diekspansi. Hanya satu tingkat yang dibaca, tidak rekursif.</summary>
    public List<string> InstallSearchRoots { get; set; } =
    [
        @"%LOCALAPPDATA%\Roblox\Versions",
        @"%ProgramFiles(x86)%\Roblox\Versions",
        @"%ProgramFiles%\Roblox\Versions",
        @"%LOCALAPPDATA%\Bloxstrap\Versions",
        @"%LOCALAPPDATA%\Fishstrap\Versions",
    ];

    public List<string> WatchedExtensions { get; set; } = [".exe", ".dll", ".json", ".xml"];

    /// <summary>Jepit nilai ke batas minimum/maksimum. Return daftar peringatan untuk laporan.</summary>
    public List<string> Normalize()
    {
        var warnings = new List<string>();
        int Clamp(string name, int value, int min, int max)
        {
            if (value < min) { warnings.Add($"{name}={value} di bawah minimum, dipakai {min}"); return min; }
            if (value > max) { warnings.Add($"{name}={value} di atas maksimum, dipakai {max}"); return max; }
            return value;
        }

        ProcessReconcileSeconds = Clamp(nameof(ProcessReconcileSeconds), ProcessReconcileSeconds, 5, 300);
        ModuleRecheckSeconds = Clamp(nameof(ModuleRecheckSeconds), ModuleRecheckSeconds, 15, 600);
        MemoryScanIntervalSeconds = Clamp(nameof(MemoryScanIntervalSeconds), MemoryScanIntervalSeconds, 60, 3600);
        MemoryScanMaxDurationMs = Clamp(nameof(MemoryScanMaxDurationMs), MemoryScanMaxDurationMs, 100, 10_000);
        MemoryScanMaxRegions = Clamp(nameof(MemoryScanMaxRegions), MemoryScanMaxRegions, 1000, 1_000_000);
        CorrelationWindowSeconds = Clamp(nameof(CorrelationWindowSeconds), CorrelationWindowSeconds, 10, 600);
        LateEventToleranceSeconds = Clamp(nameof(LateEventToleranceSeconds), LateEventToleranceSeconds, 1, 300);
        DedupWindowSeconds = Clamp(nameof(DedupWindowSeconds), DedupWindowSeconds, 5, 600);
        DedupMaxEntries = Clamp(nameof(DedupMaxEntries), DedupMaxEntries, 64, 20_000);
        CorrelationMaxEntries = Clamp(nameof(CorrelationMaxEntries), CorrelationMaxEntries, 64, 50_000);
        EventQueueCapacity = Clamp(nameof(EventQueueCapacity), EventQueueCapacity, 256, 65_536);
        HashQueueCapacity = Clamp(nameof(HashQueueCapacity), HashQueueCapacity, 16, 4096);
        HashCacheMaxEntries = Clamp(nameof(HashCacheMaxEntries), HashCacheMaxEntries, 16, 20_000);
        HashCacheTtlMinutes = Clamp(nameof(HashCacheTtlMinutes), HashCacheTtlMinutes, 1, 1440);
        HashDebounceMs = Clamp(nameof(HashDebounceMs), HashDebounceMs, 0, 30_000);
        MaxFieldLength = Clamp(nameof(MaxFieldLength), MaxFieldLength, 64, 8192);
        ReportMaxMiB = Clamp(nameof(ReportMaxMiB), ReportMaxMiB, 1, 1024);
        FlushIntervalMs = Clamp(nameof(FlushIntervalMs), FlushIntervalMs, 100, 5000);
        ResourceSampleSeconds = Clamp(nameof(ResourceSampleSeconds), ResourceSampleSeconds, 1, 60);
        ResourceLogSeconds = Clamp(nameof(ResourceLogSeconds), ResourceLogSeconds, 10, 3600);
        MemorySoftLimitMiB = Clamp(nameof(MemorySoftLimitMiB), MemorySoftLimitMiB, 32, 4096);
        MemoryHardLimitMiB = Clamp(nameof(MemoryHardLimitMiB), MemoryHardLimitMiB, MemorySoftLimitMiB, 8192);
        HistoricalLookbackHours = Clamp(nameof(HistoricalLookbackHours), HistoricalLookbackHours, 0, 168);
        HistoricalMaxScanned = Clamp(nameof(HistoricalMaxScanned), HistoricalMaxScanned, 0, 500_000);
        HistoricalMaxKept = Clamp(nameof(HistoricalMaxKept), HistoricalMaxKept, 0, 10_000);
        SysmonMaxEventsPerSecond = Clamp(nameof(SysmonMaxEventsPerSecond), SysmonMaxEventsPerSecond, 10, 10_000);
        MaxWatchedVersionDirs = Clamp(nameof(MaxWatchedVersionDirs), MaxWatchedVersionDirs, 1, 16);
        MaxModulesPerProcess = Clamp(nameof(MaxModulesPerProcess), MaxModulesPerProcess, 64, 20_000);
        MaxAutorunLookups = Clamp(nameof(MaxAutorunLookups), MaxAutorunLookups, 0, 1000);
        ShutdownDrainTimeoutMs = Clamp(nameof(ShutdownDrainTimeoutMs), ShutdownDrainTimeoutMs, 500, 30_000);
        ExecutorScriptMaxKiB = Clamp(nameof(ExecutorScriptMaxKiB), ExecutorScriptMaxKiB, 4, 16_384);
        ExecutorScriptMaxFiles = Clamp(nameof(ExecutorScriptMaxFiles), ExecutorScriptMaxFiles, 10, 20_000);
        ExecutorScriptVaultMaxMiB = Clamp(nameof(ExecutorScriptVaultMaxMiB), ExecutorScriptVaultMaxMiB, 1, 1024);
        ExecutorScriptScanDepth = Clamp(nameof(ExecutorScriptScanDepth), ExecutorScriptScanDepth, 1, 10);
        ExecutorMaxRoots = Clamp(nameof(ExecutorMaxRoots), ExecutorMaxRoots, 1, 64);
        FastTickSeconds = Clamp(nameof(FastTickSeconds), FastTickSeconds, 1, 10);
        HandleBurstSeconds = Clamp(nameof(HandleBurstSeconds), HandleBurstSeconds, 0, 900);
        StallFactor = Clamp(nameof(StallFactor), StallFactor, 2, 30);
        if (CpuSoftLimitPercent is < 0.5 or > 50)
        {
            warnings.Add($"CpuSoftLimitPercent={CpuSoftLimitPercent} di luar 0.5–50, dipakai 3");
            CpuSoftLimitPercent = 3;
        }
        return warnings;
    }

    public static CheckerConfig Load(string? path, out List<string> warnings)
    {
        warnings = [];
        var config = new CheckerConfig();
        if (path is not null && File.Exists(path))
        {
            try
            {
                using var stream = File.OpenRead(path);
                config = JsonSerializer.Deserialize(stream, ConfigJsonContext.Default.CheckerConfig) ?? new CheckerConfig();
            }
            catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException)
            {
                warnings.Add($"Config '{path}' gagal dibaca ({e.Message}); memakai default.");
                config = new CheckerConfig();
            }
        }
        warnings.AddRange(config.Normalize());
        return config;
    }
}

[JsonSourceGenerationOptions(ReadCommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true,
    PropertyNameCaseInsensitive = true, WriteIndented = true)]
[JsonSerializable(typeof(CheckerConfig))]
[JsonSerializable(typeof(IndicatorFile))]
[JsonSerializable(typeof(BaselineFile))]
internal sealed partial class ConfigJsonContext : JsonSerializerContext;
