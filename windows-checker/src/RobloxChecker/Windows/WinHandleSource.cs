using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Session;
using static RobloxChecker.Native.NativeMethods;

namespace RobloxChecker.Windows;

/// <summary>
/// Cari proses lain yang memegang handle ke proses Roblox dengan hak memori, dari tabel handle sistem.
/// Executor external (baca/tulis memori dari luar, tanpa inject dan tanpa localhost) hanya terlihat lewat jalur ini atau Sysmon event 10.
///
/// Pencocokan target:
///   object_address   alamat object kernel dari handle query milik checker sendiri ke Roblox dibandingkan dengan entri lain.
///                    Windows 11 24H2+ mengosongkan alamat ini untuk proses tanpa SeDebugPrivilege.
///   duplicate_handle fallback: handle kandidat diduplikasi ke checker dengan hak PROCESS_QUERY_LIMITED_INFORMATION saja,
///                    lalu GetProcessId. Butuh PROCESS_DUP_HANDLE ke pemilik; proses elevated ditolak bila checker bukan admin
///                    (dicatat sebagai UnresolvedOwners, tidak ditebak).
/// Memori proses mana pun tidak dibaca. Handle hasil duplikasi langsung ditutup.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class WinHandleSource : IHandleSource
{
    private const string Api = "NtQuerySystemInformation(SystemExtendedHandleInformation)";
    // SYSTEM_HANDLE_INFORMATION_EX x64: NumberOfHandles, Reserved (ULONG_PTR x2), lalu entri.
    private const int HeaderSize = 16;
    // SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX x64: Object 0, UniqueProcessId 8, HandleValue 16, GrantedAccess 24,
    // CreatorBackTraceIndex 28, ObjectTypeIndex 30, HandleAttributes 32, Reserved 36.
    private const int EntrySize = 40;
    private const int MaxBufferBytes = 64 * 1024 * 1024;
    private const int MaxDuplicatesPerScan = 4096;
    private const int ResolveTtlScans = 6;
    private const int OwnerDenied = -2;

    private readonly int _selfPid = Environment.ProcessId;
    private readonly Dictionary<(int Owner, long Handle, uint Access), (int Target, int Scan)> _resolved = new();
    private int _bufferBytes = 4 * 1024 * 1024;
    private int _scan;

    public ProbeResult<HandleScanResult> FindProcessHandles(IReadOnlyCollection<int> targetPids, uint accessMask)
    {
        if (!Environment.Is64BitProcess)
            return ProbeResult<HandleScanResult>.Fail(ProbeStatus.Unavailable, "tabel handle hanya diparse untuk proses 64-bit", Api);
        _scan++;
        var own = new Dictionary<long, (int Pid, SafeProcessHandle Handle)>();
        try
        {
            var lastError = 0;
            foreach (var pid in targetPids)
            {
                var h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)pid);
                if (h.IsInvalid)
                {
                    lastError = Marshal.GetLastWin32Error();
                    h.Dispose();
                    continue;
                }
                own[h.DangerousGetHandle().ToInt64()] = (pid, h);
            }
            if (own.Count == 0)
                return ProbeResult<HandleScanResult>.Fail(ProbeStatus.AccessDenied,
                    Win32Errors.Describe("OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) ke Roblox", lastError),
                    "OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)", lastError);

            var buffer = QueryTable(out var status);
            if (buffer == IntPtr.Zero)
                return ProbeResult<HandleScanResult>.Fail(ProbeStatus.Error, $"{Api} gagal: NTSTATUS 0x{status:X8}", Api, status);
            try
            {
                return Parse(buffer, own, targetPids.ToHashSet(), accessMask);
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        finally
        {
            foreach (var (_, h) in own.Values) h.Dispose();
        }
    }

    private IntPtr QueryTable(out int status)
    {
        while (true)
        {
            var buffer = Marshal.AllocHGlobal(_bufferBytes);
            status = NtQuerySystemInformation(SystemExtendedHandleInformation, buffer, _bufferBytes, out var needed);
            if (status == 0) return buffer;
            Marshal.FreeHGlobal(buffer);
            if (status != STATUS_INFO_LENGTH_MISMATCH || _bufferBytes >= MaxBufferBytes) return IntPtr.Zero;
            // Tabel bisa bertambah di antara dua panggilan.
            _bufferBytes = Math.Min(MaxBufferBytes, Math.Max(_bufferBytes * 2, needed + 256 * 1024));
        }
    }

    private ProbeResult<HandleScanResult> Parse(IntPtr buffer, Dictionary<long, (int Pid, SafeProcessHandle Handle)> own, HashSet<int> targets, uint accessMask)
    {
        var count = Math.Min(Marshal.ReadInt64(buffer), (_bufferBytes - HeaderSize) / EntrySize);

        // Pass 1: entri handle checker sendiri → indeks tipe "Process" dan alamat object tiap proses Roblox.
        var objects = new Dictionary<long, int>();
        var processType = -1;
        var objectMode = true;
        for (long i = 0; i < count; i++)
        {
            var e = buffer + (nint)(HeaderSize + i * EntrySize);
            if (Marshal.ReadInt64(e, 8) != _selfPid) continue;
            if (!own.TryGetValue(Marshal.ReadInt64(e, 16), out var mine)) continue;
            processType = (ushort)Marshal.ReadInt16(e, 30);
            var obj = Marshal.ReadInt64(e);
            if (obj == 0) objectMode = false;
            else objects[obj] = mine.Pid;
        }
        if (processType < 0)
            return ProbeResult<HandleScanResult>.Fail(ProbeStatus.Error, "handle query milik checker ke Roblox tidak ditemukan di tabel handle", Api);

        // Pass 2: handle bertipe Process milik proses lain dengan hak memori.
        var handles = new List<ProcessHandleInfo>();
        var unresolved = new HashSet<int>();
        var seen = new HashSet<(int, long, uint)>();
        var owners = new Dictionary<int, SafeProcessHandle?>();
        var budget = MaxDuplicatesPerScan;
        try
        {
            for (long i = 0; i < count; i++)
            {
                var e = buffer + (nint)(HeaderSize + i * EntrySize);
                if ((ushort)Marshal.ReadInt16(e, 30) != processType) continue;
                var access = (uint)Marshal.ReadInt32(e, 24);
                if ((access & accessMask) == 0) continue;
                var owner = (int)Marshal.ReadInt64(e, 8);
                if (owner is 0 or 4 || owner == _selfPid || targets.Contains(owner)) continue;

                if (objectMode)
                {
                    if (objects.TryGetValue(Marshal.ReadInt64(e), out var t)) handles.Add(new ProcessHandleInfo(owner, t, access));
                    continue;
                }

                var key = (owner, Marshal.ReadInt64(e, 16), access);
                seen.Add(key);
                int target;
                if (_resolved.TryGetValue(key, out var cached) && _scan - cached.Scan < ResolveTtlScans) target = cached.Target;
                else
                {
                    if (budget-- <= 0) continue;   // dicoba di scan berikutnya
                    target = Resolve(owner, key.Item2, owners, unresolved);
                    if (target != OwnerDenied) _resolved[key] = (target, _scan);
                }
                if (targets.Contains(target)) handles.Add(new ProcessHandleInfo(owner, target, access));
            }
        }
        finally
        {
            foreach (var h in owners.Values) h?.Dispose();
        }
        if (!objectMode)
            foreach (var k in _resolved.Keys.Where(k => !seen.Contains(k)).ToList()) _resolved.Remove(k);

        return ProbeResult<HandleScanResult>.Ok(new HandleScanResult(handles, objectMode ? "object_address" : "duplicate_handle", unresolved.ToList()));
    }

    /// <summary>PID target handle milik proses lain; -1 bila tidak bisa diduplikasi, OwnerDenied bila pemilik tidak bisa dibuka.</summary>
    private static int Resolve(int owner, long handleValue, Dictionary<int, SafeProcessHandle?> owners, HashSet<int> unresolved)
    {
        if (!owners.TryGetValue(owner, out var oh))
        {
            oh = OpenProcess(PROCESS_DUP_HANDLE, false, (uint)owner);
            if (oh.IsInvalid)
            {
                oh.Dispose();
                oh = null;
            }
            owners[owner] = oh;
        }
        if (oh is null)
        {
            unresolved.Add(owner);
            return OwnerDenied;
        }
        if (!DuplicateHandle(oh, (IntPtr)handleValue, GetCurrentProcess(), out var dup, PROCESS_QUERY_LIMITED_INFORMATION, false, 0))
            return -1;
        try
        {
            return (int)GetProcessId(dup);
        }
        finally
        {
            CloseHandle(dup);
        }
    }
}
