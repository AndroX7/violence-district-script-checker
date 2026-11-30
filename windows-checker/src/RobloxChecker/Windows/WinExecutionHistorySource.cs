using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security;
using System.Security.Principal;
using Microsoft.Win32;
using RobloxChecker.Core.Files;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Session;
using static RobloxChecker.Native.NativeMethods;

namespace RobloxChecker.Windows;

/// <summary>
/// Jejak eksekusi bawaan Windows, read-only, untuk akun yang menjalankan checker:
///   UserAssist                (HKCU, tanpa admin)  program yang dibuka dari Explorer/Start; jumlah + waktu terakhir
///   BAM                       (HKLM, biasanya butuh admin) waktu terakhir tiap exe dijalankan, termasuk yang sudah dihapus
///   Compatibility Assistant   (HKCU, tanpa admin)  path exe yang pernah dijalankan; tanpa waktu
///   Prefetch                  (C:\Windows\Prefetch, butuh admin) path exe + waktu jalan terakhir + jumlah jalan, tetap ada
///                             walau exe-nya sudah dihapus. Hanya path exe yang dipakai; daftar file lain di .pf tidak dicatat.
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
        new("Prefetch", GuardedPrefetch()),
    ];

    private const int MaxPrefetchFiles = 2048;
    private const long MaxPrefetchBytes = 4 * 1024 * 1024;
    // Lookback maksimum config 168 jam; file yang lebih tua tidak akan dilaporkan, jadi tidak perlu dibuka.
    private static readonly TimeSpan PrefetchMaxAge = TimeSpan.FromDays(8);

    private static ProbeResult<IReadOnlyList<ExecutionRecord>> GuardedPrefetch()
    {
        var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch");
        try { return ReadPrefetch(dir); }
        catch (Exception e) when (e is SecurityException or UnauthorizedAccessException)
        {
            return ProbeResult<IReadOnlyList<ExecutionRecord>>.Fail(ProbeStatus.AccessDenied, $"akses folder {dir} ditolak; butuh Administrator", "FindFirstFile " + dir);
        }
        catch (IOException e)
        {
            return ProbeResult<IReadOnlyList<ExecutionRecord>>.Fail(ProbeStatus.Error, e.Message, "FindFirstFile " + dir);
        }
    }

    private static ProbeResult<IReadOnlyList<ExecutionRecord>> ReadPrefetch(string dir)
    {
        const string api = "Prefetch";
        using (var p = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters"))
            if (p?.GetValue("EnablePrefetcher") is 0)
                return ProbeResult<IReadOnlyList<ExecutionRecord>>.Fail(ProbeStatus.Unavailable,
                    "Prefetch dimatikan (EnablePrefetcher=0); jejak eksekusi dari Prefetch tidak tersedia", api);
        if (!Directory.Exists(dir))
            return ProbeResult<IReadOnlyList<ExecutionRecord>>.Fail(ProbeStatus.NotFound, $"folder {dir} tidak ada", api);

        var files = new DirectoryInfo(dir).EnumerateFiles("*.pf").OrderByDescending(f => f.LastWriteTimeUtc).Take(MaxPrefetchFiles).ToList();
        if (files.Count == 0)
            return ProbeResult<IReadOnlyList<ExecutionRecord>>.Fail(ProbeStatus.NotFound,
                "folder Prefetch kosong (baru dibersihkan, atau layanan SysMain dimatikan)", api);

        var serials = VolumeSerials();
        var devices = DeviceMap();
        var cutoff = DateTime.UtcNow - PrefetchMaxAge;
        var list = new List<ExecutionRecord>();
        byte[]? workspace = null;
        foreach (var f in files)
        {
            if (f.LastWriteTimeUtc < cutoff) break;
            if (f.Length is 0 or > MaxPrefetchBytes) continue;
            byte[] raw;
            try { raw = File.ReadAllBytes(f.FullName); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { continue; }
            var data = Decompress(raw, ref workspace);
            if (data is null || PrefetchParser.Parse(data) is not { } info) continue;
            if (PrefetchParser.ExecutablePath(info) is not { } nt) continue;
            if (PrefetchParser.ToWin32Path(nt, s => serials.GetValueOrDefault(s), devices) is not { } path) continue;
            list.Add(new ExecutionRecord(path, info.LastRun ?? new DateTimeOffset(f.LastWriteTimeUtc), "Prefetch", info.RunCount));
        }
        return ProbeResult<IReadOnlyList<ExecutionRecord>>.Ok(list);
    }

    /// <summary>.pf Windows 10+ terkompresi Xpress Huffman ("MAM"); versi lama disimpan apa adanya.</summary>
    private static byte[]? Decompress(byte[] raw, ref byte[]? workspace)
    {
        if (!PrefetchParser.TryReadCompressedHeader(raw, out var format, out var size, out var offset)) return raw;
        if (format != COMPRESSION_FORMAT_XPRESS_HUFF) return null;
        if (workspace is null)
        {
            if (RtlGetCompressionWorkSpaceSize(COMPRESSION_FORMAT_XPRESS_HUFF, out var bufferWs, out var fragmentWs) != 0) return null;
            workspace = new byte[Math.Max(bufferWs, fragmentWs)];
        }
        var compressed = raw.AsSpan(offset).ToArray();
        var output = new byte[size];
        return RtlDecompressBufferEx(COMPRESSION_FORMAT_XPRESS_HUFF, output, (uint)size, compressed, (uint)compressed.Length, out var final, workspace) == 0 && final > 0
            ? final == size ? output : output.AsSpan(0, (int)final).ToArray()
            : null;
    }

    /// <summary>Nomor seri volume → huruf drive ("C:").</summary>
    private static Dictionary<uint, string> VolumeSerials()
    {
        var map = new Dictionary<uint, string>();
        for (var c = 'A'; c <= 'Z'; c++)
        {
            var root = c + @":\";
            if (GetVolumeInformationW(root, IntPtr.Zero, 0, out var serial, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 0))
                map.TryAdd(serial, c + ":");
        }
        return map;
    }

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
