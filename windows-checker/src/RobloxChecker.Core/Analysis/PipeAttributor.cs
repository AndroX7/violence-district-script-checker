using System.Globalization;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Session;

namespace RobloxChecker.Core.Analysis;

/// <summary>
/// PIPE_NEAR_NEW_PROCESS: named pipe baru muncul berdekatan dengan proses unsigned baru dari folder pengguna, saat Roblox
/// berjalan. Executor yang memakai pipe (bukan TCP localhost) untuk mengirim script dari UI ke DLL-nya lolos dari sinyal A;
/// ini menutup celah itu tanpa daftar nama pipe dan tanpa membuka pipe.
/// Pemilik pipe tidak bisa diketahui tanpa membuka pipe, jadi pengaitan berdasarkan waktu saja:
///   - tepat satu proses kandidat → pelaku dicantumkan (dipakai korelator sebagai sinyal P)
///   - lebih dari satu kandidat   → dicatat tanpa pelaku (tidak dikorelasikan)
/// Pipe dengan nama milik aplikasi umum (browser, Discord, .NET, PowerShell) dilewati.
/// </summary>
public static class PipeAttributor
{
    private const int MaxPipesListed = 5;

    private static readonly string[] BenignPrefixes =
    [
        "mojo.", "chrome.", "crashpad_", "edge.", "msedge.", @"LOCAL\", @"Winsock2\", "PSHost.", "dotnet-diagnostic-", "discord-ipc-",
        "CoreFxPipe_", "Anonymous Pipe", "MsFteWds", "PIPE_EVENTROOT", "GoogleCrashServices", "msys-", "cygwin-", "vscode-",
        "TSVCPIPE-", "SearchTextHarvester", "WiFiNetworkManagerTask", "openssh-ssh-agent", "gecko-crash-server-pipe", "cubeb-pipe-",
        "nvim-", "OBS-", "obs-", "steam", "Spotify", "NvMessageBus", "AMD", "RtkAudio", "ProtectedPrefix",
    ];

    public static bool IsBenignName(string name) =>
        BenignPrefixes.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase));

    public static List<Observation> Attribute(DateTimeOffset now, IReadOnlyList<string> newPipes,
        IReadOnlyList<ExecutorSignalScanner.RecentProcess> candidates)
    {
        var results = new List<Observation>();
        var pipes = newPipes.Where(p => !IsBenignName(p)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (pipes.Count == 0 || candidates.Count == 0) return results;

        var listed = string.Join(", ", pipes.Take(MaxPipesListed)) + (pipes.Count > MaxPipesListed ? $" (+{pipes.Count - MaxPipesListed})" : "");
        if (candidates.Count == 1)
        {
            var c = candidates[0];
            var o = new Observation { EventType = EventTypes.PipeNearNewProcess, Source = "PipeSnapshot", EventTime = now, Actor = c.Identity, ActorImage = c.Image };
            o.With("pipes", listed).With("pipe_count", pipes.Count.ToString(CultureInfo.InvariantCulture))
             .With("name", c.ExeName).With("process_seen", Time.Iso(c.SeenAt))
             .With("gap_seconds", ((int)(now - c.SeenAt).TotalSeconds).ToString(CultureInfo.InvariantCulture))
             .With("attribution", "waktu saja (satu-satunya proses unsigned baru di rentang ini); pipe tidak dibuka")
             .With("note", "executor yang memakai named pipe untuk mengirim script ke Roblox membuat pipe sesaat setelah dibuka");
            results.Add(o);
            return results;
        }

        var many = new Observation { EventType = EventTypes.PipeNearNewProcess, Source = "PipeSnapshot", EventTime = now };
        many.With("pipes", listed).With("pipe_count", pipes.Count.ToString(CultureInfo.InvariantCulture))
            .With("candidates", string.Join(", ", candidates.Take(5).Select(c => c.ExeName)))
            .With("attribution", $"{candidates.Count} proses unsigned baru di rentang ini; pemilik pipe tidak dapat dipastikan")
            .With("note", "tidak dikorelasikan ke proses mana pun karena kandidatnya lebih dari satu");
        results.Add(many);
        return results;
    }
}
