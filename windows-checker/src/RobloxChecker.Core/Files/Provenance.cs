using System.Globalization;
using System.Text;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Session;

namespace RobloxChecker.Core.Files;

/// <summary>Hasil baca header PE. PackerMarkers kosong = tidak ada tanda packer/protector yang dikenali.</summary>
public sealed record PeInfo(bool IsPe, IReadOnlyList<string> Sections, IReadOnlyList<string> PackerMarkers, double? EntryEntropy)
{
    public static PeInfo None { get; } = new(false, [], [], null);
}

/// <summary>
/// Pembaca header PE minimal (tanpa eksekusi, tanpa dependency). Tanda packer/protector:
///   - nama section bawaan packer umum (nama tool packer, bukan nama executor),
///   - section yang sekaligus writable + executable,
///   - entropi section entry point &gt; 7,2 bit/byte (kode terkompresi/terenkripsi; kode biasa ~5,5–6,8).
/// Packer juga dipakai software sah (game, DRM, lisensi), jadi ini hanya konteks provenance.
/// </summary>
public static class PeInspector
{
    public const double HighEntropy = 7.2;
    private const int MaxSections = 96;

    private static readonly Dictionary<string, string> PackerSections = new(StringComparer.OrdinalIgnoreCase)
    {
        [".vmp0"] = "VMProtect", [".vmp1"] = "VMProtect", [".vmp2"] = "VMProtect",
        [".themida"] = "Themida", [".winlice"] = "WinLicense",
        ["UPX0"] = "UPX", ["UPX1"] = "UPX", ["UPX2"] = "UPX",
        [".enigma1"] = "Enigma", [".enigma2"] = "Enigma",
        [".MPRESS1"] = "MPRESS", [".MPRESS2"] = "MPRESS",
        [".aspack"] = "ASPack", [".adata"] = "ASPack",
        [".petite"] = "Petite",
        [".nsp0"] = "NsPack", [".nsp1"] = "NsPack",
    };

    public static PeInfo Inspect(string path, int maxSampleBytes = 4 * 1024 * 1024)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 64 * 1024);
            return Parse(fs, maxSampleBytes);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return PeInfo.None;
        }
    }

    public static PeInfo Parse(Stream s, int maxSampleBytes = 4 * 1024 * 1024)
    {
        var head = new byte[4096];
        var n = ReadAt(s, 0, head);
        if (n < 0x40 || head[0] != 'M' || head[1] != 'Z') return PeInfo.None;
        var pe = BitConverter.ToInt32(head, 0x3C);
        if (pe <= 0 || pe > n - 24 || head[pe] != 'P' || head[pe + 1] != 'E' || head[pe + 2] != 0 || head[pe + 3] != 0) return PeInfo.None;
        int sectionCount = BitConverter.ToUInt16(head, pe + 6);
        int optSize = BitConverter.ToUInt16(head, pe + 20);
        var opt = pe + 24;
        if (opt + 20 > n) return PeInfo.None;
        var entryRva = BitConverter.ToUInt32(head, opt + 16);
        var table = opt + optSize;
        sectionCount = Math.Min(sectionCount, MaxSections);

        var tableBytes = new byte[sectionCount * 40];
        if (ReadAt(s, table, tableBytes) < tableBytes.Length) return new PeInfo(true, [], [], null);

        var names = new List<string>(sectionCount);
        var markers = new List<string>();
        (uint Ptr, uint Size)? entrySection = null;
        for (var i = 0; i < sectionCount; i++)
        {
            var o = i * 40;
            var name = Encoding.ASCII.GetString(tableBytes, o, 8).TrimEnd('\0');
            names.Add(name);
            var vsize = BitConverter.ToUInt32(tableBytes, o + 8);
            var va = BitConverter.ToUInt32(tableBytes, o + 12);
            var rawSize = BitConverter.ToUInt32(tableBytes, o + 16);
            var rawPtr = BitConverter.ToUInt32(tableBytes, o + 20);
            var flags = BitConverter.ToUInt32(tableBytes, o + 36);
            if (PackerSections.TryGetValue(name, out var tool)) AddMarker(markers, $"section:{name} ({tool})");
            // IMAGE_SCN_MEM_EXECUTE 0x20000000 + IMAGE_SCN_MEM_WRITE 0x80000000
            if ((flags & 0x20000000) != 0 && (flags & 0x80000000) != 0) AddMarker(markers, $"rwx_section:{name}");
            if (entryRva >= va && entryRva < va + Math.Max(vsize, rawSize)) entrySection = (rawPtr, rawSize);
        }

        double? entropy = null;
        if (entrySection is { Size: > 0 } es)
        {
            var sample = new byte[(int)Math.Min(es.Size, (uint)Math.Max(4096, maxSampleBytes))];
            var read = ReadAt(s, es.Ptr, sample);
            if (read >= 4096)
            {
                entropy = Math.Round(Entropy(sample.AsSpan(0, read)), 2);
                if (entropy > HighEntropy) AddMarker(markers, $"entry_entropy:{entropy.Value.ToString("0.00", CultureInfo.InvariantCulture)}");
            }
        }
        return new PeInfo(true, names, markers, entropy);
    }

    public static double Entropy(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return 0;
        Span<int> counts = stackalloc int[256];
        foreach (var b in data) counts[b]++;
        double h = 0;
        foreach (var c in counts)
        {
            if (c == 0) continue;
            var p = (double)c / data.Length;
            h -= p * Math.Log2(p);
        }
        return h;
    }

    private static int ReadAt(Stream s, long offset, byte[] buffer)
    {
        if (offset < 0 || offset >= s.Length) return 0;
        s.Position = offset;
        var total = 0;
        while (total < buffer.Length)
        {
            var r = s.Read(buffer, total, buffer.Length - total);
            if (r <= 0) break;
            total += r;
        }
        return total;
    }

    private static void AddMarker(List<string> markers, string m)
    {
        if (!markers.Contains(m)) markers.Add(m);
    }
}

/// <summary>Asal-usul file executable: tanda tangan, packer, waktu file, dan Mark-of-the-Web (Zone.Identifier).</summary>
public sealed record Provenance(
    bool Exists, SignatureInfo? Signature, PeInfo Pe, DateTimeOffset? Created, DateTimeOffset? Modified, long? Size,
    int? ZoneId, string? HostUrl, string? ReferrerUrl)
{
    public bool Unsigned => Signature is { } s && !s.Status.StartsWith("Valid", StringComparison.OrdinalIgnoreCase) && s.Status != "Unavailable";
    public bool Packed => Pe.PackerMarkers.Count > 0;
    /// <summary>Unsigned atau ter-pack. Lokasi/zona download saja tidak dihitung (hampir semua exe hasil download).</summary>
    public bool Suspicious => Exists && (Unsigned || Packed);

    public Observation AddTo(Observation o)
    {
        o.With("exists", Exists ? "yes" : "no")
         .With("signature", Signature?.Status).With("signer", Signature?.Signer)
         .With("packer", Pe.PackerMarkers.Count > 0 ? string.Join(", ", Pe.PackerMarkers) : Pe.IsPe ? "tidak terdeteksi" : null)
         .With("entry_entropy", Pe.EntryEntropy?.ToString("0.00", CultureInfo.InvariantCulture))
         .With("created", Created is { } c ? Time.Iso(c) : null)
         .With("modified", Modified is { } m ? Time.Iso(m) : null)
         .With("size", Size?.ToString(CultureInfo.InvariantCulture))
         .With("motw_zone", ZoneId is { } z ? $"{z} ({ZoneName(z)})" : null)
         .With("downloaded_from", HostUrl)
         .With("download_referrer", ReferrerUrl);
        return o;
    }

    public static string ZoneName(int zone) => zone switch
    {
        0 => "local",
        1 => "intranet",
        2 => "trusted",
        3 => "internet",
        4 => "restricted",
        _ => "?",
    };
}

public sealed class ProvenanceInspector(ISignatureVerifier signatures)
{
    public Provenance Inspect(string path)
    {
        FileInfo fi;
        try { fi = new FileInfo(path); }
        catch (Exception e) when (e is ArgumentException or NotSupportedException or PathTooLongException) { return new Provenance(false, null, PeInfo.None, null, null, null, null, null, null); }
        if (!fi.Exists) return new Provenance(false, null, PeInfo.None, null, null, null, null, null, null);

        var sig = signatures.IsAvailable ? signatures.Verify(path) : null;
        var pe = PeInspector.Inspect(path);
        var (zone, host, referrer) = ReadZoneIdentifier(path);
        DateTimeOffset? created = null, modified = null;
        try
        {
            created = fi.CreationTime;
            modified = fi.LastWriteTime;
        }
        catch (IOException) { }
        return new Provenance(true, sig, pe, created, modified, fi.Length, zone, host, referrer);
    }

    /// <summary>Alternate data stream "file:Zone.Identifier" (NTFS). URL dipotong sampai path; query dan fragment dibuang.</summary>
    public static (int? Zone, string? HostUrl, string? ReferrerUrl) ReadZoneIdentifier(string path)
    {
        try
        {
            var ads = path + ":Zone.Identifier";
            if (!File.Exists(ads)) return (null, null, null);
            var info = new FileInfo(ads);
            if (info.Length > 16 * 1024) return (null, null, null);
            return ParseZoneIdentifier(File.ReadAllText(ads));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return (null, null, null);
        }
    }

    public static (int? Zone, string? HostUrl, string? ReferrerUrl) ParseZoneIdentifier(string text)
    {
        int? zone = null;
        string? host = null, referrer = null;
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            var eq = line.IndexOf('=');
            if (eq <= 0) continue;
            var key = line[..eq].Trim();
            var value = line[(eq + 1)..].Trim();
            if (key.Equals("ZoneId", StringComparison.OrdinalIgnoreCase) && int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var z)) zone = z;
            else if (key.Equals("HostUrl", StringComparison.OrdinalIgnoreCase)) host = StripQuery(value);
            else if (key.Equals("ReferrerUrl", StringComparison.OrdinalIgnoreCase)) referrer = StripQuery(value);
        }
        return (zone, host, referrer);
    }

    private static string? StripQuery(string url)
    {
        if (string.IsNullOrEmpty(url) || url.Equals("about:internet", StringComparison.OrdinalIgnoreCase)) return null;
        var cut = url.IndexOfAny(['?', '#']);
        return cut >= 0 ? url[..cut] : url;
    }
}
