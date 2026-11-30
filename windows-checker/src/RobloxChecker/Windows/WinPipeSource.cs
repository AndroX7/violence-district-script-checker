using System.Runtime.Versioning;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Session;

namespace RobloxChecker.Windows;

/// <summary>Daftar nama di \\.\pipe\ (FindFirstFile). Pipe tidak dibuka, jadi koneksi executor tidak terganggu.</summary>
[SupportedOSPlatform("windows")]
internal sealed class WinPipeSource : IPipeSource
{
    private const string Prefix = @"\\.\pipe\";

    public ProbeResult<IReadOnlyList<string>> Snapshot()
    {
        try
        {
            var names = Directory.GetFiles(Prefix).Select(p => p.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase) ? p[Prefix.Length..] : p).ToList();
            return ProbeResult<IReadOnlyList<string>>.Ok(names);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return ProbeResult<IReadOnlyList<string>>.Fail(ProbeStatus.Error, $"{e.GetType().Name}: {e.Message}", @"Directory.GetFiles(\\.\pipe\)");
        }
    }
}
