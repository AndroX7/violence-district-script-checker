using System.Text.RegularExpressions;

namespace RobloxChecker.Gui.Services;

/// <summary>
/// ID akun Roblox untuk ditampilkan di strip sesi (supaya admin yang menonton share screen tahu akun mana yang diperiksa).
/// Sumber: log lokal Roblox (%LOCALAPPDATA%\Roblox\logs). Hanya ditampilkan di layar; tidak ditulis ke laporan dan tidak
/// dikirim ke mana pun. Best effort: format log Roblox bisa berubah, jadi kalau tidak ketemu cukup tampil "not detected".
/// </summary>
internal static partial class RobloxAccountProbe
{
    private const int MaxBytesPerLog = 4 * 1024 * 1024;

    [GeneratedRegex(@"(?:""userId""\s*:\s*|userid:|UserId[=:]\s*|""UserId""\s*:\s*)(\d{3,15})", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex UserIdPattern();

    [GeneratedRegex(@"""(?:Username|UserName|username)""\s*:\s*""([A-Za-z0-9_]{3,20})""", RegexOptions.CultureInvariant)]
    private static partial Regex UserNamePattern();

    public static (string? UserId, string? UserName) Find()
    {
        try
        {
            var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Roblox", "logs");
            if (!Directory.Exists(dir)) return (null, null);
            var logs = new DirectoryInfo(dir).GetFiles("*.log").OrderByDescending(f => f.LastWriteTimeUtc).Take(4);
            foreach (var log in logs)
            {
                var text = ReadTail(log.FullName);
                var id = LastMatch(UserIdPattern(), text);
                if (id is null) continue;
                return (id, LastMatch(UserNamePattern(), text));
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
        return (null, null);
    }

    private static string? LastMatch(Regex regex, string text)
    {
        string? value = null;
        foreach (Match m in regex.Matches(text))
            if (m.Groups[1].Value != "0") value = m.Groups[1].Value;
        return value;
    }

    private static string ReadTail(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (stream.Length > MaxBytesPerLog) stream.Seek(-MaxBytesPerLog, SeekOrigin.End);
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }
}
