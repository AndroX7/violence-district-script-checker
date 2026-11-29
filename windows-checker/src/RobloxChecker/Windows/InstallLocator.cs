using System.Runtime.Versioning;
using Microsoft.Win32;
using RobloxChecker.Core.Analysis;
using RobloxChecker.Core.Config;
using RobloxChecker.Core.Session;

namespace RobloxChecker.Windows;

/// <summary>
/// Temukan folder versi Roblox dari bukti lokal: proses Roblox yang berjalan, folder "Versions" yang dikenal
/// (hanya satu tingkat, tidak rekursif), dan handler protokol roblox-player di registry (read-only).
/// </summary>
[SupportedOSPlatform("windows")]
internal static class InstallLocator
{
    private static readonly string[] Executables = ["RobloxPlayerBeta.exe", "RobloxStudioBeta.exe"];

    public static (List<string> VersionDirs, List<string> Roots, string Note) Locate(
        CheckerConfig cfg, IProcessSource source, IProcessInspector inspector, RobloxMatcher matcher)
    {
        var notes = new List<string>();
        var dirs = new List<string>();
        var roots = new List<string>();

        try
        {
            foreach (var p in source.Snapshot().Where(p => matcher.IsRobloxName(p.ExeName)))
            {
                // Hanya client (bukan launcher/crash handler yang bisa berada di Downloads), supaya tidak memantau folder profil.
                if (!Executables.Contains(p.ExeName, StringComparer.OrdinalIgnoreCase)) continue;
                var path = inspector.GetDetails(p.Pid).Value?.ImagePath;
                if (path is not null && matcher.IsRobloxImage(path) && Path.GetDirectoryName(path) is { } d && !dirs.Contains(d, StringComparer.OrdinalIgnoreCase))
                {
                    dirs.Add(d);
                    notes.Add("proses berjalan");
                }
            }
        }
        catch (Exception e) when (e is not OutOfMemoryException) { notes.Add("snapshot proses gagal: " + e.Message); }

        foreach (var raw in cfg.InstallSearchRoots)
        {
            var root = Environment.ExpandEnvironmentVariables(raw);
            if (root.Contains('%', StringComparison.Ordinal) || !Directory.Exists(root)) continue;
            roots.Add(root);
            try
            {
                var candidates = new DirectoryInfo(root).EnumerateDirectories()
                    .Where(d => Executables.Any(e => File.Exists(Path.Combine(d.FullName, e))))
                    .OrderByDescending(d => d.LastWriteTimeUtc);
                foreach (var d in candidates)
                    if (!dirs.Contains(d.FullName, StringComparer.OrdinalIgnoreCase)) dirs.Add(d.FullName);
                notes.Add("folder Versions: " + root);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { notes.Add($"{root}: {e.Message}"); }
        }

        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Classes\roblox-player\shell\open\command", writable: false);
            if (key?.GetValue(null) is string command)
            {
                var exe = ParseExe(command);
                if (exe is not null && Path.GetDirectoryName(exe) is { } d)
                {
                    if (Executables.Any(e => File.Exists(Path.Combine(d, e))) && !dirs.Contains(d, StringComparer.OrdinalIgnoreCase))
                        dirs.Add(d);
                    notes.Add("handler roblox-player: " + Path.GetFileName(exe));
                }
            }
        }
        catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or IOException) { }

        return (dirs.Take(cfg.MaxWatchedVersionDirs).ToList(), roots, string.Join("; ", notes.Distinct()));
    }

    private static string? ParseExe(string command)
    {
        command = command.Trim();
        if (command.StartsWith('"'))
        {
            var end = command.IndexOf('"', 1);
            return end > 1 ? command[1..end] : null;
        }
        var i = command.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        return i > 0 ? command[..(i + 4)] : null;
    }
}
