using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security;
using System.Security.Principal;
using Microsoft.Win32;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Session;
using static RobloxChecker.Native.NativeMethods;

namespace RobloxChecker.Windows;

/// <summary>
/// Jejak eksekusi bawaan Windows, read-only, untuk akun yang menjalankan checker:
///   UserAssist                (HKCU, tanpa admin)  program yang dibuka dari Explorer/Start; jumlah + waktu terakhir
///   BAM                       (HKLM, biasanya butuh admin) waktu terakhir tiap exe dijalankan, termasuk yang sudah dihapus
///   Compatibility Assistant   (HKCU, tanpa admin)  path exe yang pernah dijalankan; tanpa waktu
/// Penyaringan (lokasi, tanda tangan, lookback) dilakukan di EnvironmentScanner; sumber ini tidak menulis apa pun.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class WinExecutionHistorySource : IExecutionHistorySource
{
    private const string UserAssistExe = @"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\Count";
    private const string CompatStore = @"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store";
    private const int MaxEntriesPerSource = 20_000;

    public IReadOnlyList<ExecutionHistoryResult> Read() =>
    [
        new("UserAssist", Guarded(@"HKCU\" + UserAssistExe, ReadUserAssist)),
        new("BAM", Guarded(@"HKLM\SYSTEM\CurrentControlSet\Services\bam", ReadBam)),
        new("CompatibilityAssistant", Guarded(@"HKCU\" + CompatStore, ReadCompatStore)),
    ];

    private static ProbeResult<IReadOnlyList<ExecutionRecord>> Guarded(string key, Func<ProbeResult<IReadOnlyList<ExecutionRecord>>> read)
    {
        try { return read(); }
        catch (Exception e) when (e is SecurityException or UnauthorizedAccessException)
        {
            return ProbeResult<IReadOnlyList<ExecutionRecord>>.Fail(ProbeStatus.AccessDenied, $"akses registry {key} ditolak ({e.GetType().Name}); biasanya butuh Administrator", "RegOpenKeyEx " + key);
        }
        catch (IOException e)
        {
            return ProbeResult<IReadOnlyList<ExecutionRecord>>.Fail(ProbeStatus.Error, e.Message, "RegOpenKeyEx " + key);
        }
    }

    private static ProbeResult<IReadOnlyList<ExecutionRecord>> ReadUserAssist()
    {
        using var key = Registry.CurrentUser.OpenSubKey(UserAssistExe);
        if (key is null) return ProbeResult<IReadOnlyList<ExecutionRecord>>.Fail(ProbeStatus.NotFound, "key UserAssist tidak ada", "RegOpenKeyEx");
        var list = new List<ExecutionRecord>();
        foreach (var name in key.GetValueNames().Take(MaxEntriesPerSource))
        {
            var path = ResolveKnownFolder(Rot13(name));
            if (path is null || !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) continue;
            if (key.GetValue(name) is not byte[] { Length: >= 68 } data) continue;
            var runs = BitConverter.ToInt32(data, 4);
            var ft = BitConverter.ToInt64(data, 60);
            list.Add(new ExecutionRecord(path, FromFileTime(ft), "UserAssist", runs > 0 ? runs : null));
        }
        return ProbeResult<IReadOnlyList<ExecutionRecord>>.Ok(list);
    }

    private static ProbeResult<IReadOnlyList<ExecutionRecord>> ReadBam()
    {
        var sid = WindowsIdentity.GetCurrent().User?.Value;
        if (sid is null) return ProbeResult<IReadOnlyList<ExecutionRecord>>.Fail(ProbeStatus.Error, "SID pengguna tidak terbaca", "WindowsIdentity");
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\" + sid)
                        ?? Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\bam\UserSettings\" + sid);
        if (key is null) return ProbeResult<IReadOnlyList<ExecutionRecord>>.Fail(ProbeStatus.NotFound, "key BAM untuk pengguna ini tidak ada", "RegOpenKeyEx");
        var devices = DeviceMap();
        var list = new List<ExecutionRecord>();
        foreach (var name in key.GetValueNames().Take(MaxEntriesPerSource))
        {
            if (!name.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)) continue;   // aplikasi UWP disimpan dengan nama paket
            if (key.GetValue(name) is not byte[] { Length: >= 8 } data) continue;
            var path = devices.Where(d => name.StartsWith(d.Device + @"\", StringComparison.OrdinalIgnoreCase))
                              .Select(d => d.Drive + name[d.Device.Length..]).FirstOrDefault();
            if (path is null) continue;
            list.Add(new ExecutionRecord(path, FromFileTime(BitConverter.ToInt64(data, 0)), "BAM"));
        }
        return ProbeResult<IReadOnlyList<ExecutionRecord>>.Ok(list);
    }

    private static ProbeResult<IReadOnlyList<ExecutionRecord>> ReadCompatStore()
    {
        using var key = Registry.CurrentUser.OpenSubKey(CompatStore);
        if (key is null) return ProbeResult<IReadOnlyList<ExecutionRecord>>.Fail(ProbeStatus.NotFound, "key Compatibility Assistant tidak ada", "RegOpenKeyEx");
        var list = key.GetValueNames().Take(MaxEntriesPerSource)
            .Where(n => n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && n.Length > 3 && n[1] == ':')
            .Select(n => new ExecutionRecord(n, null, "CompatibilityAssistant")).ToList();
        return ProbeResult<IReadOnlyList<ExecutionRecord>>.Ok(list);
    }

    private static DateTimeOffset? FromFileTime(long ft)
    {
        if (ft <= 0) return null;
        try { return DateTimeOffset.FromFileTime(ft); }
        catch (ArgumentOutOfRangeException) { return null; }
    }

    public static string Rot13(string s) => string.Create(s.Length, s, (span, src) =>
    {
        for (var i = 0; i < src.Length; i++)
        {
            var c = src[i];
            span[i] = c switch
            {
                >= 'a' and <= 'z' => (char)('a' + (c - 'a' + 13) % 26),
                >= 'A' and <= 'Z' => (char)('A' + (c - 'A' + 13) % 26),
                _ => c,
            };
        }
    });

    /// <summary>"{GUID}\rel\path.exe" → path absolut lewat SHGetKnownFolderPath. Path absolut dikembalikan apa adanya.</summary>
    private static string? ResolveKnownFolder(string name)
    {
        if (name.Length > 3 && name[1] == ':') return name;
        if (!name.StartsWith('{')) return null;
        var close = name.IndexOf('}');
        if (close < 0 || !Guid.TryParse(name[..(close + 1)], out var id)) return null;
        if (SHGetKnownFolderPath(id, 0, IntPtr.Zero, out var p) != 0) return null;
        try
        {
            var root = Marshal.PtrToStringUni(p);
            return root is null ? null : root + name[(close + 1)..];
        }
        finally
        {
            Marshal.FreeCoTaskMem(p);
        }
    }

    private static List<(string Device, string Drive)> DeviceMap()
    {
        var map = new List<(string, string)>();
        var buf = new char[1024];
        for (var c = 'A'; c <= 'Z'; c++)
        {
            var drive = c + ":";
            var n = QueryDosDeviceW(drive, buf, (uint)buf.Length);
            if (n == 0) continue;
            var target = new string(buf, 0, (int)n).Split('\0')[0];
            if (target.Length > 0) map.Add((target, drive));
        }
        return map;
    }
}
