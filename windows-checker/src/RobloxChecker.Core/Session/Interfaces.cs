using RobloxChecker.Core.Config;
using RobloxChecker.Core.Mapping;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Pipeline;

namespace RobloxChecker.Core.Session;

public sealed record RawProcess(int Pid, int ParentPid, string ExeName);

/// <summary>Problems: API yang gagal sebagian (mis. path terbaca tapi waktu mulai tidak), dengan kode error.</summary>
public sealed record ProcessDetails(string? ImagePath, DateTimeOffset? StartTime, string? Problems = null);

public sealed record ModuleInfo(string Path, ulong BaseAddress, uint Size);

public sealed record MemoryMapSummary(
    int Regions, int CommittedRegions, int ImageExecRegions, int MappedExecRegions, int PrivateExecRegions,
    int RwxRegions, int PrivateRwxRegions, long PrivateExecBytes, bool Truncated, TimeSpan Duration, string? StopReason = null);

public sealed record SignatureInfo(string Status, string? Signer);

/// <summary>
/// Alamat awal satu thread (Win32StartAddress). RegionType = tipe region memori di alamat itu: "image" (modul dari file),
/// "private" atau "mapped" (tidak didukung file modul), atau null kalau region tidak terbaca. AllocationBase dipakai untuk
/// mengelompokkan thread dari blok memori yang sama.
/// </summary>
public sealed record ThreadStartInfo(int ThreadId, ulong StartAddress, string? RegionType = null, ulong? AllocationBase = null, uint? Protect = null);

/// <summary>Satu baris tabel TCP beserta PID pemiliknya. Alamat dalam bentuk teks (IPv4/IPv6).</summary>
public sealed record TcpConnection(int OwnerPid, string LocalAddress, int LocalPort, string RemoteAddress, int RemotePort, string State)
{
    public bool IsLoopback => IsLoopbackAddress(LocalAddress) && (State == "LISTEN" || IsLoopbackAddress(RemoteAddress));

    public static bool IsLoopbackAddress(string a) => a.StartsWith("127.", StringComparison.Ordinal) || a == "::1";
}

/// <summary>Enumerasi proses ringan (mis. Toolhelp32 snapshot). Tidak membuka handle ke proses.</summary>
public interface IProcessSource
{
    IReadOnlyList<RawProcess> Snapshot();
}

/// <summary>Pemeriksaan per proses dengan hak akses minimum. Penolakan Windows dikembalikan sebagai status, bukan dilewati.</summary>
public interface IProcessInspector
{
    ProbeResult<ProcessDetails> GetDetails(int pid);
    ProbeResult<IReadOnlyList<ModuleInfo>> GetModules(int pid, int maxModules);
    ProbeResult<MemoryMapSummary> GetMemoryMap(int pid, int maxRegions, TimeSpan budget, CancellationToken ct);

    /// <summary>Alamat awal thread proses (tanpa membaca isi memori). Default: tidak tersedia di platform ini.</summary>
    ProbeResult<IReadOnlyList<ThreadStartInfo>> GetThreadStarts(int pid, int maxThreads) =>
        ProbeResult<IReadOnlyList<ThreadStartInfo>>.Fail(ProbeStatus.Unavailable, "alamat awal thread tidak tersedia di platform ini", "GetThreadStarts");
}

/// <summary>Tabel koneksi TCP sistem (GetExtendedTcpTable). Tidak butuh admin, tidak membuka handle ke proses.</summary>
public interface IConnectionSource
{
    ProbeResult<IReadOnlyList<TcpConnection>> SnapshotTcp();
}

/// <summary>Satu handle proses milik proses lain yang menunjuk ke proses target (mis. Roblox).</summary>
public sealed record ProcessHandleInfo(int OwnerPid, int TargetPid, uint GrantedAccess);

/// <summary>
/// Method: cara target handle dicocokkan ("object_address" atau "duplicate_handle").
/// UnresolvedOwners: proses pemilik handle proses berhak memori yang tidak bisa diperiksa (mis. proses elevated saat checker bukan admin).
/// </summary>
public sealed record HandleScanResult(IReadOnlyList<ProcessHandleInfo> Handles, string Method, IReadOnlyList<int> UnresolvedOwners);

/// <summary>
/// Tabel handle sistem (NtQuerySystemInformation). Menemukan proses lain yang memegang handle ke proses target dengan
/// hak tertentu, tanpa Sysmon. Tidak membaca memori siapa pun.
/// </summary>
public interface IHandleSource
{
    ProbeResult<HandleScanResult> FindProcessHandles(IReadOnlyCollection<int> targetPids, uint accessMask);
}

/// <summary>
/// Jendela top-level. Judul jendela sengaja tidak diambil (privasi); hanya nama class.
/// DisplayAffinity = GetWindowDisplayAffinity (0 = normal, 0x1 WDA_MONITOR, 0x11 WDA_EXCLUDEFROMCAPTURE): selain 0, jendela
/// tidak ikut terekam screenshot/share screen.
/// </summary>
public sealed record WindowInfo(int Pid, string ClassName, uint Style, uint ExStyle, int Left, int Top, int Right, int Bottom, bool Visible,
    uint DisplayAffinity = 0)
{
    public bool HiddenFromCapture => DisplayAffinity != 0;

    public long Area => Math.Max(0L, (long)(Right - Left)) * Math.Max(0L, (long)(Bottom - Top));
}

/// <summary>Enumerasi jendela top-level (EnumWindows). Tidak butuh admin, tidak membuka handle ke proses.</summary>
public interface IWindowSource
{
    ProbeResult<IReadOnlyList<WindowInfo>> Snapshot();
}

/// <summary>Driver kernel yang sedang aktif. ImagePath sudah dinormalisasi ke path Win32 bila bisa.</summary>
public sealed record DriverInfo(string Name, string? ImagePath);

public interface IDriverSource
{
    ProbeResult<IReadOnlyList<DriverInfo>> ActiveDrivers();
    /// <summary>Bit CodeIntegrityOptions (SystemCodeIntegrityInformation).</summary>
    ProbeResult<uint> CodeIntegrityOptions();

    /// <summary>Secure Boot UEFI: 1 = aktif, 0 = mati. NotFound = firmware tanpa Secure Boot (BIOS legacy) atau tidak terbaca.</summary>
    ProbeResult<uint> SecureBootState() =>
        ProbeResult<uint>.Fail(ProbeStatus.Unavailable, "status Secure Boot tidak tersedia di platform ini", "SecureBootState");
}

/// <summary>Satu jejak eksekusi program. LastRun null kalau sumbernya tidak menyimpan waktu.</summary>
public sealed record ExecutionRecord(string Path, DateTimeOffset? LastRun, string Source, int? RunCount = null);

public sealed record ExecutionHistoryResult(string Source, ProbeResult<IReadOnlyList<ExecutionRecord>> Result);

/// <summary>Jejak eksekusi bawaan Windows (UserAssist, BAM, Compatibility Assistant). Read-only.</summary>
public interface IExecutionHistorySource
{
    IReadOnlyList<ExecutionHistoryResult> Read();
}

/// <summary>Nama named pipe yang ada saat ini. Pipe tidak dibuka/disambungkan.</summary>
public interface IPipeSource
{
    ProbeResult<IReadOnlyList<string>> Snapshot();
}

/// <summary>
/// Proxy sistem. Scope: "WinINet (pengguna)" atau "WinHTTP (mesin)". Server/AutoConfigUrl apa adanya dari registry/API;
/// Core yang memutuskan apa yang dicatat (alamat non-lokal tidak ditulis ke laporan).
/// </summary>
public sealed record ProxySetting(string Scope, bool Enabled, string? Server, string? AutoConfigUrl, string? Bypass);

/// <summary>Sertifikat di store Trusted Root. Store: "CurrentUser\Root" atau "LocalMachine\Root".</summary>
public sealed record RootCertInfo(string Store, string Subject, string Issuer, string Thumbprint, DateTimeOffset? NotBefore, DateTimeOffset? NotAfter);

/// <summary>Adapter jaringan. Kind: tipe dari OS (mis. "Tunnel", "Ppp", "Ethernet").</summary>
public sealed record NetworkAdapterInfo(string Name, string Description, string Kind, bool Up);

/// <summary>Konfigurasi jaringan lokal yang bisa dipakai untuk menyadap/mengubah lalu lintas. Read-only, tanpa admin.</summary>
public interface INetworkConfigSource
{
    ProbeResult<IReadOnlyList<ProxySetting>> Proxies();
    ProbeResult<IReadOnlyList<RootCertInfo>> RootCertificates();
    ProbeResult<IReadOnlyList<NetworkAdapterInfo>> Adapters();
}

public interface ISignatureVerifier
{
    bool IsAvailable { get; }
    SignatureInfo Verify(string path);
}

/// <summary>Yang dibutuhkan sumber event dari sesi.</summary>
public sealed class SourceContext
{
    public required EventBus Bus { get; init; }
    public required SysmonMapper Mapper { get; init; }
    public required CheckerConfig Config { get; init; }
    public required DateTimeOffset SessionStart { get; init; }
}

/// <summary>Sumber event opsional (Sysmon live, log historis, simulasi).</summary>
public interface IEventSource : IDisposable
{
    string Name { get; }
    /// <summary>Return status fitur; jangan melempar kalau dependency tidak ada.</summary>
    FeatureState Start(SourceContext context, CancellationToken ct);
}

/// <summary>Penelusuran startup/service/task/driver yang terkait image dari temuan. Read-only.</summary>
public interface IPersistenceInspector : IDisposable
{
    FeatureState Start(SourceContext context, CancellationToken ct);
    void RequestLookup(string imagePath, string relatedEventId);
}

public sealed class NullSignatureVerifier : ISignatureVerifier
{
    public bool IsAvailable => false;
    public SignatureInfo Verify(string path) => new("Unavailable", null);
}

public enum FeatureStatusKind { Active, Off, Unavailable, Disabled, NotImplemented }

public sealed record FeatureState(FeatureStatusKind Kind, string Detail)
{
    public static FeatureState Active(string detail = "") => new(FeatureStatusKind.Active, detail);
    public static FeatureState Unavailable(string detail) => new(FeatureStatusKind.Unavailable, detail);
    public static FeatureState Off(string detail = "nonaktif pada mode ini") => new(FeatureStatusKind.Off, detail);
    public static FeatureState NotImplemented(string detail) => new(FeatureStatusKind.NotImplemented, detail);

    public string Text => Kind switch
    {
        FeatureStatusKind.Active => "active",
        FeatureStatusKind.Off => "off",
        FeatureStatusKind.Unavailable => "unavailable",
        FeatureStatusKind.Disabled => "disabled",
        _ => "belum tersedia",
    } + (string.IsNullOrEmpty(Detail) ? "" : " (" + Detail + ")");
}

/// <summary>Semua dependency platform; diisi oleh aplikasi Windows atau oleh mode simulasi.</summary>
public sealed class PlatformServices
{
    public required IProcessSource ProcessSource { get; init; }
    public required IProcessInspector ProcessInspector { get; init; }
    public ISignatureVerifier SignatureVerifier { get; init; } = new NullSignatureVerifier();
    public IConnectionSource? ConnectionSource { get; init; }
    public IHandleSource? HandleSource { get; init; }
    public IWindowSource? WindowSource { get; init; }
    public IDriverSource? DriverSource { get; init; }
    public IExecutionHistorySource? ExecutionHistorySource { get; init; }
    public IPipeSource? PipeSource { get; init; }
    public INetworkConfigSource? NetworkConfigSource { get; init; }
    /// <summary>Folder pengguna yang dipindai untuk pola folder executor (nama folder saja).</summary>
    public List<(string Path, int Depth)> UserFolderRoots { get; init; } = [];
    /// <summary>Path exe checker sendiri (dikecualikan dari riwayat eksekusi).</summary>
    public string? SelfImage { get; init; }
    /// <summary>Folder log client Roblox (%LOCALAPPDATA%\Roblox\logs). Hanya baris yang cocok fungsi khusus executor yang dicatat.</summary>
    public List<string> RobloxLogDirectories { get; init; } = [];
    /// <summary>File hosts Windows (System32\drivers\etc\hosts). Hanya entri untuk domain Roblox yang dicatat.</summary>
    public string? HostsFile { get; init; }
    public List<string> InstallDirectories { get; init; } = [];
    public List<string> VersionRoots { get; init; } = [];
    /// <summary>Folder uji tester (opsi --validation-watch-dir). Bukan instalasi Roblox.</summary>
    public List<string> ValidationWatchDirs { get; init; } = [];
    public string InstallDiscoveryNote { get; init; } = "";
    public List<IEventSource> HistoricalSources { get; init; } = [];
    public List<IEventSource> LiveSources { get; init; } = [];
    public IPersistenceInspector? PersistenceInspector { get; init; }
    public Dictionary<string, FeatureState> ExtraFeatures { get; init; } = new();
    public bool IsElevated { get; init; }
    public int SelfPid { get; init; } = Environment.ProcessId;
}
