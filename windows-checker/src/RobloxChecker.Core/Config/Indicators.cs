using System.Globalization;
using System.Text.Json;

namespace RobloxChecker.Core.Config;

public sealed class IndicatorFile
{
    public string? Version { get; set; }
    public List<IndicatorEntry> Indicators { get; set; } = [];
}

public sealed class IndicatorEntry
{
    public string? Id { get; set; }
    /// <summary>sha256 | file_name | pipe_name | signer</summary>
    public string? Type { get; set; }
    public string? Value { get; set; }
    public string? Source { get; set; }
    /// <summary>yyyy-MM-dd</summary>
    public string? Date { get; set; }
    public string? Reason { get; set; }
}

public sealed record IndicatorMatch(IndicatorEntry Entry, string MatchKind)
{
    public string Describe() =>
        $"indikator {Entry.Id} ({MatchKind}, sumber: {Entry.Source}, tanggal: {Entry.Date}, alasan: {Entry.Reason})";
}

/// <summary>
/// Indikator yang dapat diperbarui. File kosong/tidak ada tetap valid. Entri tanpa sumber, tanggal,
/// atau alasan ditolak supaya tidak ada indikator karangan tanpa asal-usul.
/// </summary>
public sealed class IndicatorSet
{
    private readonly Dictionary<string, IndicatorEntry> _sha256 = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, IndicatorEntry> _fileNames = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, IndicatorEntry> _pipes = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<IndicatorEntry> _signers = [];

    public static IndicatorSet Empty { get; } = new();
    public int Count => _sha256.Count + _fileNames.Count + _pipes.Count + _signers.Count;
    public string? Version { get; private set; }

    public static IndicatorSet Load(string? path, out List<string> rejected)
    {
        rejected = [];
        var set = new IndicatorSet();
        if (path is null || !File.Exists(path)) return set;
        IndicatorFile? file;
        try
        {
            using var stream = File.OpenRead(path);
            file = JsonSerializer.Deserialize(stream, ConfigJsonContext.Default.IndicatorFile);
        }
        catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException)
        {
            rejected.Add($"File indikator gagal dibaca: {e.Message}");
            return set;
        }
        if (file is null) return set;
        set.Version = file.Version;
        foreach (var entry in file.Indicators)
        {
            var problem = Validate(entry);
            if (problem is not null)
            {
                rejected.Add($"{entry.Id ?? "(tanpa id)"}: {problem}");
                continue;
            }
            set.Add(entry);
        }
        return set;
    }

    public void Add(IndicatorEntry entry)
    {
        var value = entry.Value!.Trim();
        switch (entry.Type!.ToLowerInvariant())
        {
            case "sha256": _sha256[value] = entry; break;
            case "file_name": _fileNames[value] = entry; break;
            case "pipe_name": _pipes[value.TrimStart('\\')] = entry; break;
            case "signer": _signers.Add(entry); break;
        }
    }

    internal static string? Validate(IndicatorEntry e)
    {
        if (string.IsNullOrWhiteSpace(e.Id)) return "id kosong";
        if (string.IsNullOrWhiteSpace(e.Value)) return "value kosong";
        if (string.IsNullOrWhiteSpace(e.Source)) return "source wajib diisi";
        if (string.IsNullOrWhiteSpace(e.Reason)) return "reason wajib diisi";
        if (!DateOnly.TryParseExact(e.Date, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
            return "date harus yyyy-MM-dd";
        return e.Type?.ToLowerInvariant() switch
        {
            "sha256" => e.Value.Trim().Length == 64 && e.Value.Trim().All(Uri.IsHexDigit) ? null : "sha256 harus 64 karakter hex",
            "file_name" or "pipe_name" or "signer" => null,
            _ => "type harus sha256 | file_name | pipe_name | signer",
        };
    }

    public IndicatorMatch? MatchSha256(string? sha256) =>
        sha256 is not null && _sha256.TryGetValue(sha256, out var e) ? new(e, "sha256 sama persis") : null;

    public IndicatorMatch? MatchFileName(string? path)
    {
        if (string.IsNullOrEmpty(path)) return null;
        var name = Path.GetFileName(path.Replace('\\', Path.DirectorySeparatorChar));
        return _fileNames.TryGetValue(name, out var e) ? new(e, "nama file sama") : null;
    }

    public IndicatorMatch? MatchPipe(string? pipeName) =>
        pipeName is not null && _pipes.TryGetValue(pipeName.TrimStart('\\'), out var e) ? new(e, "nama pipe sama") : null;

    public IndicatorMatch? MatchSigner(string? signer)
    {
        if (string.IsNullOrEmpty(signer)) return null;
        foreach (var e in _signers)
            if (signer.Contains(e.Value!, StringComparison.OrdinalIgnoreCase)) return new(e, "nama penanda tangan mengandung nilai indikator");
        return null;
    }
}

public sealed class BaselineFile
{
    /// <summary>Nama folder versi Roblox, mis. "version-0123456789abcdef".</summary>
    public string? RobloxVersion { get; set; }
    public string? Source { get; set; }
    public string? CreatedAt { get; set; }
    public List<BaselineEntry> Files { get; set; } = [];
}

public sealed class BaselineEntry
{
    public string? RelativePath { get; set; }
    public string? Sha256 { get; set; }
}

/// <summary>
/// Baseline tepercaya = referensi dari sumber yang dapat diverifikasi dan versinya sama.
/// Berbeda dengan snapshot awal sesi, yang hanya pembanding perubahan selama monitoring.
/// </summary>
public sealed class TrustedBaseline
{
    private readonly Dictionary<string, string> _files = new(StringComparer.OrdinalIgnoreCase);
    public string? RobloxVersion { get; private init; }
    public string? Source { get; private init; }
    public bool IsLoaded => _files.Count > 0 && RobloxVersion is not null;

    public static TrustedBaseline? Load(string? path, out string status)
    {
        if (path is null) { status = "Baseline tepercaya tidak diberikan; INTEGRITY_MISMATCH tidak akan ditetapkan."; return null; }
        try
        {
            using var stream = File.OpenRead(path);
            var file = JsonSerializer.Deserialize(stream, ConfigJsonContext.Default.BaselineFile);
            if (file?.RobloxVersion is null || string.IsNullOrWhiteSpace(file.Source) || file.Files.Count == 0)
            {
                status = "Baseline ditolak: robloxVersion, source, dan files wajib diisi.";
                return null;
            }
            var baseline = new TrustedBaseline { RobloxVersion = file.RobloxVersion, Source = file.Source };
            foreach (var f in file.Files)
                if (f.RelativePath is not null && f.Sha256 is { Length: 64 })
                    baseline._files[Normalize(f.RelativePath)] = f.Sha256;
            status = $"Baseline dimuat: versi {baseline.RobloxVersion}, {baseline._files.Count} file, sumber: {baseline.Source}";
            return baseline;
        }
        catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException)
        {
            status = $"Baseline gagal dibaca: {e.Message}";
            return null;
        }
    }

    public bool AppliesTo(string versionDirName) =>
        string.Equals(versionDirName, RobloxVersion, StringComparison.OrdinalIgnoreCase);

    public string? ExpectedSha256(string relativePath) =>
        _files.TryGetValue(Normalize(relativePath), out var h) ? h : null;

    private static string Normalize(string p) => p.Replace('/', '\\').TrimStart('\\');
}
