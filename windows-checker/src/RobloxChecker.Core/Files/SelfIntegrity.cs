using System.Security.Cryptography;

namespace RobloxChecker.Core.Files;

/// <summary>
/// SHA-256 exe checker sendiri, dicetak di laporan dan layar hasil. Panitia mencocokkannya dengan hash rilis resmi untuk
/// memastikan pemain menjalankan checker yang tidak dimodifikasi. Dihitung sekali per proses.
/// </summary>
public static class SelfIntegrity
{
    private static readonly Lock Gate = new();
    private static string? _path;
    private static string? _hash;

    public static string? Sha256(string? path)
    {
        if (string.IsNullOrEmpty(path)) return null;
        lock (Gate)
        {
            if (_hash is not null && string.Equals(_path, path, StringComparison.OrdinalIgnoreCase)) return _hash;
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                _hash = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
                _path = path;
                return _hash;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
        }
    }

    /// <summary>Nama peserta untuk laporan: satu baris, tanpa karakter kontrol, maksimal 64 karakter.</summary>
    public static string CleanParticipant(string? name)
    {
        var s = new string((name ?? "").Where(c => !char.IsControl(c)).ToArray()).Trim();
        return s.Length > 64 ? s[..64] : s;
    }
}
