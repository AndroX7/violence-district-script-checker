using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Session;
using static RobloxChecker.Native.NativeMethods;

namespace RobloxChecker.Windows;

/// <summary>Satu snapshot Toolhelp32 per rekonsiliasi; tidak membuka handle ke proses mana pun.</summary>
[SupportedOSPlatform("windows")]
internal static class Win32Errors
{
    public static string Name(int code) => code switch
    {
        0 => "ERROR_SUCCESS",
        5 => "ERROR_ACCESS_DENIED",
        6 => "ERROR_INVALID_HANDLE",
        18 => "ERROR_NO_MORE_FILES",
        24 => "ERROR_BAD_LENGTH",
        31 => "ERROR_GEN_FAILURE",
        87 => "ERROR_INVALID_PARAMETER",
        122 => "ERROR_INSUFFICIENT_BUFFER",
        299 => "ERROR_PARTIAL_COPY",
        998 => "ERROR_NOACCESS",
        _ => "?",
    };

    public static string Describe(string api, int code) =>
        $"{api} gagal: Win32 {code} {Name(code)} ({new Win32Exception(code).Message})";
}

/// <summary>Satu snapshot Toolhelp32 per rekonsiliasi; tidak membuka handle ke proses mana pun.</summary>
[SupportedOSPlatform("windows")]
internal sealed class WinProcessSource : IProcessSource
{
    public IReadOnlyList<RawProcess> Snapshot()
    {
        using var snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap.IsInvalid)
        {
            var err = Marshal.GetLastWin32Error();
            throw new Win32Exception(err, Win32Errors.Describe("CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)", err));
        }
        var list = new List<RawProcess>(256);
        var entry = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>() };
        if (!Process32FirstW(snap, ref entry))
        {
            var err = Marshal.GetLastWin32Error();
            throw new Win32Exception(err, Win32Errors.Describe("Process32FirstW", err));
        }
        do
        {
            list.Add(new RawProcess((int)entry.th32ProcessID, (int)entry.th32ParentProcessID, entry.szExeFile));
        } while (Process32NextW(snap, ref entry));
        return list;
    }
}

/// <summary>
/// Pemeriksaan per proses dengan hak minimum:
/// - detail (path, waktu mulai): OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)
/// - modul: CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32)
/// - peta memori (Advanced): OpenProcess(PROCESS_QUERY_INFORMATION) + VirtualQueryEx, hanya metadata region
/// Tidak ada ReadProcessMemory, tidak ada hak tulis, tidak ada upaya melewati proteksi.
/// Setiap kegagalan dicatat dengan nama API dan kode Win32 apa adanya; penyebabnya tidak ditebak.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class WinProcessInspector : IProcessInspector
{
    private const string OpenLimited = "OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)";
    private const string OpenQuery = "OpenProcess(PROCESS_QUERY_INFORMATION)";
    private const string ModuleSnapshot = "CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32)";

    public ProbeResult<ProcessDetails> GetDetails(int pid)
    {
        using var h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)pid);
        if (h.IsInvalid) return Fail<ProcessDetails>(OpenLimited, Marshal.GetLastWin32Error());

        var problems = new List<string>(0);
        string? path = null;
        var buffer = new char[1024];
        var size = (uint)buffer.Length;
        if (QueryFullProcessImageNameW(h, 0, buffer, ref size)) path = new string(buffer, 0, (int)size);
        else problems.Add(Win32Errors.Describe("QueryFullProcessImageNameW", Marshal.GetLastWin32Error()));

        DateTimeOffset? start = null;
        if (GetProcessTimes(h, out var creation, out _, out _, out _) && creation > 0) start = DateTimeOffset.FromFileTime(creation);
        else problems.Add(Win32Errors.Describe("GetProcessTimes", Marshal.GetLastWin32Error()));

        return ProbeResult<ProcessDetails>.Ok(new ProcessDetails(path, start, problems.Count == 0 ? null : string.Join("; ", problems)));
    }

    public ProbeResult<IReadOnlyList<ModuleInfo>> GetModules(int pid, int maxModules)
    {
        var lastError = 0;
        for (var attempt = 0; attempt < 3; attempt++)
        {
            using var snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, (uint)pid);
            if (snap.IsInvalid)
            {
                lastError = Marshal.GetLastWin32Error();
                if (lastError == ERROR_PARTIAL_COPY) continue; // dokumentasi Toolhelp32: modul sedang dimuat, coba lagi
                return Fail<IReadOnlyList<ModuleInfo>>(ModuleSnapshot, lastError);
            }
            var list = new List<ModuleInfo>(128);
            var entry = new MODULEENTRY32W { dwSize = (uint)Marshal.SizeOf<MODULEENTRY32W>() };
            if (!Module32FirstW(snap, ref entry))
                return Fail<IReadOnlyList<ModuleInfo>>("Module32FirstW", Marshal.GetLastWin32Error());
            do
            {
                list.Add(new ModuleInfo(entry.szExePath, (ulong)entry.modBaseAddr, entry.modBaseSize));
            } while (list.Count < maxModules && Module32NextW(snap, ref entry));
            return ProbeResult<IReadOnlyList<ModuleInfo>>.Ok(list);
        }
        return Fail<IReadOnlyList<ModuleInfo>>(ModuleSnapshot + " (3x percobaan)", lastError);
    }

    public ProbeResult<MemoryMapSummary> GetMemoryMap(int pid, int maxRegions, TimeSpan budget, CancellationToken ct)
    {
        using var h = OpenProcess(PROCESS_QUERY_INFORMATION, false, (uint)pid);
        if (h.IsInvalid) return Fail<MemoryMapSummary>(OpenQuery, Marshal.GetLastWin32Error());

        var sw = Stopwatch.StartNew();
        int regions = 0, committed = 0, imageExec = 0, mappedExec = 0, privateExec = 0, rwx = 0, privateRwx = 0;
        long privateExecBytes = 0;
        var truncated = false;
        string? stop = null;
        var address = IntPtr.Zero;
        var mbiSize = (UIntPtr)(uint)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();

        while (true)
        {
            if (regions >= maxRegions || sw.Elapsed > budget || ct.IsCancellationRequested) { truncated = true; stop = "batas waktu/region"; break; }
            if (VirtualQueryEx(h, address, out var mbi, mbiSize) == UIntPtr.Zero)
            {
                var err = Marshal.GetLastWin32Error();
                // ERROR_INVALID_PARAMETER = alamat melewati akhir ruang alamat (selesai normal).
                if (err != ERROR_INVALID_PARAMETER)
                {
                    if (regions == 0) return Fail<MemoryMapSummary>("VirtualQueryEx", err);
                    truncated = true;
                    stop = Win32Errors.Describe("VirtualQueryEx", err);
                }
                break;
            }
            regions++;
            if (mbi.State == MEM_COMMIT)
            {
                committed++;
                var protect = mbi.Protect & 0xFF;
                var exec = protect is PAGE_EXECUTE or PAGE_EXECUTE_READ or PAGE_EXECUTE_READWRITE or PAGE_EXECUTE_WRITECOPY;
                var isRwx = protect is PAGE_EXECUTE_READWRITE or PAGE_EXECUTE_WRITECOPY;
                if (exec)
                {
                    switch (mbi.Type)
                    {
                        case MEM_IMAGE: imageExec++; break;
                        case MEM_MAPPED: mappedExec++; break;
                        case MEM_PRIVATE: privateExec++; privateExecBytes += (long)mbi.RegionSize; break;
                    }
                }
                if (isRwx)
                {
                    rwx++;
                    if (mbi.Type == MEM_PRIVATE) privateRwx++;
                }
            }
            var next = (long)mbi.BaseAddress + (long)mbi.RegionSize;
            if (next <= (long)address || next < 0) break;
            address = (IntPtr)next;
        }
        return ProbeResult<MemoryMapSummary>.Ok(new MemoryMapSummary(regions, committed, imageExec, mappedExec, privateExec,
            rwx, privateRwx, privateExecBytes, truncated, sw.Elapsed, stop));
    }

    /// <summary>
    /// Alamat awal thread: Toolhelp32 (semua thread sistem, difilter PID) → OpenThread(THREAD_QUERY_LIMITED_INFORMATION, atau
    /// THREAD_QUERY_INFORMATION bila ditolak) → NtQueryInformationThread(ThreadQuerySetWin32StartAddress). Tipe region di alamat
    /// itu dari VirtualQueryEx (butuh PROCESS_QUERY_INFORMATION; kalau ditolak, RegionType null dan Core memakai daftar modul).
    /// Tidak ada ReadProcessMemory; isi memori tidak dibaca.
    /// </summary>
    public ProbeResult<IReadOnlyList<ThreadStartInfo>> GetThreadStarts(int pid, int maxThreads)
    {
        var tids = new List<uint>(128);
        using (var snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0))
        {
            if (snap.IsInvalid) return Fail<IReadOnlyList<ThreadStartInfo>>("CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD)", Marshal.GetLastWin32Error());
            var entry = new THREADENTRY32 { dwSize = (uint)Marshal.SizeOf<THREADENTRY32>() };
            if (!Thread32First(snap, ref entry)) return Fail<IReadOnlyList<ThreadStartInfo>>("Thread32First", Marshal.GetLastWin32Error());
            do
            {
                if (entry.th32OwnerProcessID == (uint)pid) tids.Add(entry.th32ThreadID);
            } while (tids.Count < maxThreads && Thread32Next(snap, ref entry));
        }
        if (tids.Count == 0)
            return ProbeResult<IReadOnlyList<ThreadStartInfo>>.Fail(ProbeStatus.NotFound, "tidak ada thread untuk PID ini (proses sudah berhenti?)", "Thread32Next");

        using var proc = OpenProcess(PROCESS_QUERY_INFORMATION, false, (uint)pid);
        var mbiSize = (UIntPtr)(uint)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();
        var list = new List<ThreadStartInfo>(tids.Count);
        var lastError = 0;
        string lastApi = "OpenThread(THREAD_QUERY_LIMITED_INFORMATION)";
        foreach (var tid in tids)
        {
            if (!TryStartAddress(tid, out var start, out lastApi, out lastError)) continue;
            string? region = null;
            ulong? allocBase = null;
            uint? protect = null;
            if (!proc.IsInvalid && start != IntPtr.Zero && VirtualQueryEx(proc, start, out var mbi, mbiSize) != UIntPtr.Zero && mbi.State == MEM_COMMIT)
            {
                region = mbi.Type switch { MEM_IMAGE => "image", MEM_PRIVATE => "private", MEM_MAPPED => "mapped", _ => null };
                allocBase = (ulong)(long)mbi.AllocationBase;
                protect = mbi.Protect;
            }
            list.Add(new ThreadStartInfo((int)tid, (ulong)(long)start, region, allocBase, protect));
        }
        if (list.Count == 0) return Fail<IReadOnlyList<ThreadStartInfo>>(lastApi, lastError);
        return ProbeResult<IReadOnlyList<ThreadStartInfo>>.Ok(list);
    }

    private static bool TryStartAddress(uint tid, out IntPtr start, out string api, out int error)
    {
        start = IntPtr.Zero;
        error = 0;
        foreach (var (access, name) in new[] { (THREAD_QUERY_LIMITED_INFORMATION, "THREAD_QUERY_LIMITED_INFORMATION"), (THREAD_QUERY_INFORMATION, "THREAD_QUERY_INFORMATION") })
        {
            api = $"OpenThread({name})";
            using var th = OpenThread(access, false, tid);
            if (th.IsInvalid) { error = Marshal.GetLastWin32Error(); continue; }
            api = "NtQueryInformationThread(ThreadQuerySetWin32StartAddress)";
            var status = NtQueryInformationThread(th, ThreadQuerySetWin32StartAddress, out start, IntPtr.Size, out _);
            if (status == 0) return true;
            error = status == STATUS_ACCESS_DENIED ? ERROR_ACCESS_DENIED : status;
            if (status != STATUS_ACCESS_DENIED) return false;
        }
        api = "OpenThread/NtQueryInformationThread";
        return false;
    }

    private static ProbeResult<T> Fail<T>(string api, int error)
    {
        var status = error switch
        {
            ERROR_ACCESS_DENIED => ProbeStatus.AccessDenied,
            ERROR_INVALID_PARAMETER => ProbeStatus.NotFound, // bisa juga PID tidak valid; detail tetap memuat kode asli
            _ => ProbeStatus.Error,
        };
        return ProbeResult<T>.Fail(status, Win32Errors.Describe(api, error), api, error);
    }
}
