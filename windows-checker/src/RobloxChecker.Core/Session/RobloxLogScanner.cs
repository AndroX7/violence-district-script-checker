using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using RobloxChecker.Core.Config;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Pipeline;

namespace RobloxChecker.Core.Session;

/// <summary>
/// Log client Roblox (%LOCALAPPDATA%\Roblox\logs) dicari nama fungsi yang hanya ada di executor (getgenv, hookfunction,
/// loadstring(game:HttpGet(...)), dll.). Output print/error script ikut tertulis di log ini, termasuk script yang dijalankan
/// executor. Script game biasa tidak bisa memanggil fungsi ini.
/// Read-only. Yang dicatat hanya baris yang cocok (dipotong), bukan isi log lain. Panggilan pertama membaca log dalam rentang
/// lookback; panggilan berikutnya hanya membaca baris baru, jadi executor yang dipakai di tengah sesi ikut tertangkap.
/// </summary>
public sealed partial class RobloxLogScanner
{
    private const string Source = "RobloxLogs";
    private const int MaxFiles = 8;
    private const long MaxReadBytes = 8 * 1024 * 1024;
    private const int MaxExcerpt = 240;
    private const int MaxReported = 50;

    private readonly EventBus _bus;
    private readonly IReadOnlyList<string> _dirs;
    private readonly DateTimeOffset _sessionStart;
    private readonly TimeSpan _lookback;
    private readonly Dictionary<string, long> _offsets = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _seen = new(StringComparer.Ordinal);
    private readonly HashSet<string> _unavailable = new(StringComparer.OrdinalIgnoreCase);

    public RobloxLogScanner(EventBus bus, CheckerConfig cfg, IReadOnlyList<string> dirs, DateTimeOffset sessionStart)
    {
        _bus = bus;
        _dirs = dirs;
        _sessionStart = sessionStart;
        _lookback = TimeSpan.FromHours(cfg.HistoricalLookbackHours);
    }

    public int FilesRead => _offsets.Count;
    public int LinesMatched { get; private set; }
    public int Reported { get; private set; }

    // Fungsi/library khusus executor (UNC/sUNC). Kata utuh, supaya nama FFlag seperti FFlagHttpGetAsyncX tidak ikut.
    [GeneratedRegex(@"loadstring\s*\(\s*game\s*:\s*HttpGet(?:Async)?|\b(?:getgenv|getrenv|getsenv|getreg|getgc|getrawmetatable|setrawmetatable|" +
                    @"setreadonly|make_writeable|hookfunction|hookmetamethod|newcclosure|checkcaller|islclosure|identifyexecutor|getexecutorname|" +
                    @"firetouchinterest|fireclickdetector|fireproximityprompt|getconnections|setclipboard|writefile|readfile|makefolder|" +
                    @"queue_on_teleport|http_request|syn\.request|Drawing\.new|game:HttpGet(?:Async)?)\b",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex ExecutorApi();

    [GeneratedRegex(@"https?://[^\s""'`<>\)\]\}]+", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex Url();

    public void Scan(DateTimeOffset now, CancellationToken ct = default)
    {
        foreach (var dir in _dirs)
        {
            if (ct.IsCancellationRequested) return;
            List<FileInfo> files;
            try
            {
                if (!Directory.Exists(dir)) continue;
                files = new DirectoryInfo(dir).EnumerateFiles("*.log").OrderByDescending(f => f.LastWriteTimeUtc).Take(MaxFiles).ToList();
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                Unavailable(now, dir, e.Message);
                continue;
            }
            foreach (var f in files)
            {
                if (ct.IsCancellationRequested) return;
                if (!_offsets.ContainsKey(f.FullName) && f.LastWriteTime < now - _lookback) continue;
                try { ReadNew(now, f); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Unavailable(now, f.FullName, e.Message); }
            }
        }
    }

    private void ReadNew(DateTimeOffset now, FileInfo f)
    {
        using var fs = new FileStream(f.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 64 * 1024);
        var first = !_offsets.TryGetValue(f.FullName, out var known) || known > fs.Length;
        var start = first ? Math.Max(0, fs.Length - MaxReadBytes) : known;
        var length = (int)Math.Min(fs.Length - start, MaxReadBytes);
        if (length <= 0) return;
        var buf = new byte[length];
        fs.Seek(start, SeekOrigin.Begin);
        fs.ReadExactly(buf);

        // Baris terakhir yang belum selesai ditulis Roblox dibaca ulang pada panggilan berikutnya.
        var end = Array.LastIndexOf(buf, (byte)'\n');
        if (end < 0) { _offsets[f.FullName] = start; return; }
        _offsets[f.FullName] = start + end + 1;
        var lines = Encoding.UTF8.GetString(buf, 0, end).Split('\n');
        for (var i = first && start > 0 ? 1 : 0; i < lines.Length; i++)   // mulai di tengah file: baris pertama terpotong
            Inspect(now, f.Name, lines[i].TrimEnd('\r'));
    }

    private void Inspect(DateTimeOffset now, string file, string line)
    {
        var hits = ExecutorApi().Matches(line);
        if (hits.Count == 0) return;
        LinesMatched++;
        var apis = hits.Select(m => Normalize(m.Value)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var time = LineTime(line);
        var message = Message(line);
        var key = string.Join(",", apis) + "|" + (message.Length > 120 ? message[..120] : message);
        if (Reported >= MaxReported || !_seen.Add(key)) return;
        Reported++;

        var url = Url().Match(message) is { Success: true } u ? u.Value.TrimEnd('.', ',', ';', '"', '\'') : null;
        var o = new Observation
        {
            EventType = EventTypes.RobloxLogExecutorTrace,
            Source = Source,
            EventTime = time ?? now,
            Origin = time is { } t && t < _sessionStart ? EventOrigin.Historical : EventOrigin.Live,
        };
        o.With("log_file", file).With("line_time", time is { } lt ? Time.Iso(lt) : "tidak terbaca")
         .With("apis", string.Join(", ", apis))
         .With("url", url)
         .With("excerpt", message.Length > MaxExcerpt ? message[..MaxExcerpt] + "…" : message)
         .With("note", "baris output/error script di log Roblox yang menyebut fungsi khusus executor; script game biasa tidak bisa memanggilnya");
        _bus.TryPublish(o);
    }

    private static string Normalize(string api) =>
        api.StartsWith("loadstring", StringComparison.OrdinalIgnoreCase) ? "loadstring(game:HttpGet)" : api;

    /// <summary>"2024-05-01T10:00:00.123Z,12.3,1a2b,6 [FLog::Output] pesan" → waktu di awal baris.</summary>
    public static DateTimeOffset? LineTime(string line)
    {
        var comma = line.IndexOf(',');
        if (comma is < 10 or > 40) return null;
        return DateTimeOffset.TryParse(line.AsSpan(0, comma), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var t) ? t.ToLocalTime() : null;
    }

    /// <summary>Teks setelah tag [FLog::...]; kalau tidak ada tag, seluruh baris.</summary>
    public static string Message(string line)
    {
        var tag = line.IndexOf("] ", StringComparison.Ordinal);
        var open = line.IndexOf('[');
        return (open >= 0 && tag > open ? line[(tag + 2)..] : line).Trim();
    }

    private void Unavailable(DateTimeOffset now, string path, string reason)
    {
        if (!_unavailable.Add(path)) return;
        _bus.TryPublish(new Observation { EventType = EventTypes.CheckUnavailable, Source = Source, EventTime = now, Category = EventCategory.Coverage }
            .With("check", "roblox_logs").With("path", path).With("reason", reason));
    }
}
