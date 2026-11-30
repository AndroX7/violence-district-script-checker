using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace RobloxChecker.Core.Files;

/// <summary>Isi file Prefetch (.pf) yang dipakai checker: nama exe, path file yang disentuh, waktu jalan terakhir, jumlah jalan.</summary>
public sealed record PrefetchInfo(int Version, string ExeName, IReadOnlyList<string> FileNames, DateTimeOffset? LastRun, int? RunCount);

/// <summary>
/// Parser format Prefetch Windows (SCCA versi 17/23/26/30/31) yang sudah didekompresi. Read-only, tanpa API Windows, sehingga
/// bisa dites di platform mana pun. Windows 10+ menyimpan .pf terkompresi (header "MAM", Xpress Huffman); dekompresinya
/// dilakukan sisi Windows (RtlDecompressBufferEx).
/// </summary>
public static partial class PrefetchParser
{
    private const int MaxFileNames = 8192;
    private const int MaxUncompressed = 16 * 1024 * 1024;

    /// <summary>Header kompresi "MAM": format (4 = Xpress Huffman), ukuran setelah dekompresi, dan offset data.</summary>
    public static bool TryReadCompressedHeader(ReadOnlySpan<byte> data, out int format, out int uncompressedSize, out int dataOffset)
    {
        format = uncompressedSize = dataOffset = 0;
        if (data.Length < 8 || data[0] != (byte)'M' || data[1] != (byte)'A' || data[2] != (byte)'M') return false;
        format = data[3] & 0x0F;
        dataOffset = (data[3] & 0x80) != 0 ? 12 : 8;   // 0x80: ada CRC32 sebelum data
        var size = BinaryPrimitives.ReadUInt32LittleEndian(data[4..]);
        if (size is 0 or > MaxUncompressed || data.Length <= dataOffset) return false;
        uncompressedSize = (int)size;
        return true;
    }

    public static PrefetchInfo? Parse(ReadOnlySpan<byte> d, DateTimeOffset? notAfter = null)
    {
        if (d.Length < 0xD8 || d[4] != (byte)'S' || d[5] != (byte)'C' || d[6] != (byte)'C' || d[7] != (byte)'A') return null;
        var version = (int)U32(d, 0);
        if (version is not (17 or 23 or 26 or 30 or 31)) return null;

        var exe = Utf16Z(d.Slice(0x10, 60));
        var names = new List<string>();
        var strOff = U32(d, 0x64);
        var strSize = U32(d, 0x68);
        if (strOff < d.Length && strSize <= d.Length - strOff)
        {
            var text = Encoding.Unicode.GetString(d.Slice((int)strOff, (int)strSize & ~1));
            foreach (var s in text.Split('\0', StringSplitOptions.RemoveEmptyEntries))
            {
                names.Add(s);
                if (names.Count >= MaxFileNames) break;
            }
        }

        var limit = (notAfter ?? DateTimeOffset.UtcNow).AddDays(1);
        DateTimeOffset? last = null;
        var (timesOff, times) = version switch { 17 => (0x78, 1), 23 => (0x80, 1), _ => (0x80, 8) };
        for (var i = 0; i < times; i++)
            if (FileTime(BinaryPrimitives.ReadInt64LittleEndian(d[(timesOff + i * 8)..]), limit) is { } t && (last is null || t > last)) last = t;

        var countOff = version switch
        {
            17 => 0x90,
            23 => 0x98,
            26 => 0xD0,
            _ => U32(d, 0x54) == 0x128 ? 0xC8 : 0xD0,   // v30 varian 2 (header file info 212 byte) vs varian 1
        };
        var count = U32(d, countOff);
        return new PrefetchInfo(version, exe, names, last, count is > 0 and < 1_000_000 ? (int)count : null);
    }

    /// <summary>Path exe itu sendiri dari daftar file (berakhiran \NAMA.EXE). Nama di header terpotong di 29 karakter.</summary>
    public static string? ExecutablePath(PrefetchInfo info)
    {
        if (info.ExeName.Length == 0) return null;
        var exact = info.FileNames.FirstOrDefault(n => n.EndsWith(@"\" + info.ExeName, StringComparison.OrdinalIgnoreCase));
        if (exact is not null || info.ExeName.Length < 29) return exact;
        return info.FileNames.FirstOrDefault(n =>
        {
            var slash = n.LastIndexOf('\\');
            return slash >= 0 && n.EndsWith(".EXE", StringComparison.OrdinalIgnoreCase) &&
                   n.AsSpan(slash + 1).StartsWith(info.ExeName, StringComparison.OrdinalIgnoreCase);
        });
    }

    [GeneratedRegex(@"^\\VOLUME\{[0-9A-F]+-([0-9A-F]{8})\}(\\.*)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex VolumePath();

    /// <summary>
    /// "\VOLUME{waktu-serial}\USERS\..." (Win10+) lewat nomor seri volume, atau "\DEVICE\HARDDISKVOLUMEn\..." lewat peta device,
    /// menjadi "C:\USERS\...". Null kalau volumenya tidak terpasang lagi.
    /// </summary>
    public static string? ToWin32Path(string path, Func<uint, string?> driveForSerial, IReadOnlyList<(string Device, string Drive)> devices)
    {
        var m = VolumePath().Match(path);
        if (m.Success)
            return uint.TryParse(m.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var serial) &&
                   driveForSerial(serial) is { } drive ? drive + m.Groups[2].Value : null;
        foreach (var (device, drv) in devices)
            if (path.StartsWith(device + @"\", StringComparison.OrdinalIgnoreCase)) return drv + path[device.Length..];
        return null;
    }

    private static uint U32(ReadOnlySpan<byte> d, int offset) =>
        offset + 4 <= d.Length ? BinaryPrimitives.ReadUInt32LittleEndian(d[offset..]) : 0;

    private static string Utf16Z(ReadOnlySpan<byte> b)
    {
        var s = Encoding.Unicode.GetString(b);
        var z = s.IndexOf('\0');
        return z >= 0 ? s[..z] : s;
    }

    private static DateTimeOffset? FileTime(long ft, DateTimeOffset limit)
    {
        if (ft <= 0) return null;
        try
        {
            var t = DateTimeOffset.FromFileTime(ft);
            return t.Year >= 2005 && t <= limit ? t : null;
        }
        catch (ArgumentOutOfRangeException) { return null; }
    }
}
