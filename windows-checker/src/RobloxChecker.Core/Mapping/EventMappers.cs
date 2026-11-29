using System.Globalization;
using RobloxChecker.Core.Analysis;
using RobloxChecker.Core.Config;
using RobloxChecker.Core.Model;

namespace RobloxChecker.Core.Mapping;

/// <summary>Proses yang pernah berinteraksi dengan Roblox selama sesi (terbatas), agar pipe/jaringan mereka ikut relevan.</summary>
public sealed class RelevantActors
{
    private readonly int _max;
    private readonly HashSet<string> _keys = new(StringComparer.OrdinalIgnoreCase);
    private readonly Lock _lock = new();

    public RelevantActors(int max = 256) => _max = max;

    public void Add(string? guid)
    {
        if (string.IsNullOrEmpty(guid)) return;
        lock (_lock) if (_keys.Count < _max) _keys.Add(guid);
    }

    public bool Contains(string? guid)
    {
        if (string.IsNullOrEmpty(guid)) return false;
        lock (_lock) return _keys.Contains(guid);
    }
}

/// <summary>
/// Ubah field event Sysmon (sudah diekstrak per nama) menjadi Observation. Event yang tidak berkaitan dengan Roblox,
/// proses yang berinteraksi dengannya, atau indikator terverifikasi dibuang di sini. Command line tidak pernah disimpan.
/// </summary>
public sealed class SysmonMapper
{
    public const string LogName = "Microsoft-Windows-Sysmon/Operational";

    public static readonly IReadOnlyDictionary<int, string[]> FieldsByEvent = new Dictionary<int, string[]>
    {
        [1] = ["UtcTime", "ProcessGuid", "ProcessId", "Image", "OriginalFileName", "Company", "IntegrityLevel", "Hashes", "ParentProcessGuid", "ParentProcessId", "ParentImage"],
        [3] = ["UtcTime", "ProcessGuid", "ProcessId", "Image", "Protocol", "Initiated", "DestinationIp", "DestinationHostname", "DestinationPort"],
        [5] = ["UtcTime", "ProcessGuid", "ProcessId", "Image"],
        [6] = ["UtcTime", "ImageLoaded", "Hashes", "Signed", "Signature", "SignatureStatus"],
        [7] = ["UtcTime", "ProcessGuid", "ProcessId", "Image", "ImageLoaded", "OriginalFileName", "Company", "Hashes", "Signed", "Signature", "SignatureStatus"],
        [8] = ["UtcTime", "SourceProcessGuid", "SourceProcessId", "SourceImage", "TargetProcessGuid", "TargetProcessId", "TargetImage", "NewThreadId", "StartAddress", "StartModule", "StartFunction"],
        [10] = ["UtcTime", "SourceProcessGUID", "SourceProcessId", "SourceImage", "TargetProcessGUID", "TargetProcessId", "TargetImage", "GrantedAccess", "CallTrace"],
        [17] = ["UtcTime", "ProcessGuid", "ProcessId", "PipeName", "Image"],
        [18] = ["UtcTime", "ProcessGuid", "ProcessId", "PipeName", "Image"],
        [25] = ["UtcTime", "ProcessGuid", "ProcessId", "Image", "Type"],
    };

    private readonly RobloxMatcher _roblox;
    private readonly IndicatorSet _indicators;
    private readonly ProcessRegistry _registry;
    private readonly RelevantActors _actors;
    private readonly int _selfPid;
    private readonly string? _selfImage;

    public SysmonMapper(RobloxMatcher roblox, IndicatorSet indicators, ProcessRegistry registry, RelevantActors actors,
        int selfPid, string? selfImage)
    {
        _roblox = roblox;
        _indicators = indicators;
        _registry = registry;
        _actors = actors;
        _selfPid = selfPid;
        _selfImage = selfImage;
    }

    public Observation? Map(int eventId, IReadOnlyDictionary<string, string?> d, DateTimeOffset recordTime, EventOrigin origin,
        string sourceName = "Sysmon")
    {
        var time = ParseUtc(Get(d, "UtcTime")) ?? recordTime;
        var source = $"{sourceName}/{eventId}";
        switch (eventId)
        {
            case 1:
            {
                var image = Get(d, "Image");
                var parent = Get(d, "ParentImage");
                var guid = Get(d, "ProcessGuid");
                var sha = Sha256Of(Get(d, "Hashes"));
                var isRoblox = _roblox.IsRobloxImage(image);
                var relevant = isRoblox || _roblox.IsRobloxImage(parent) || _actors.Contains(guid) ||
                               _indicators.MatchSha256(sha) is not null || _indicators.MatchFileName(image) is not null;
                if (!relevant) return null;
                var pid = Int(Get(d, "ProcessId"));
                if (isRoblox) _registry.Register(pid, time, guid, image);
                var o = New(EventTypes.ProcessCreateObserved, source, time, origin,
                    subject: new ProcessIdentity(pid, time, guid), subjectImage: image,
                    actor: new ProcessIdentity(Int(Get(d, "ParentProcessId")), null, Get(d, "ParentProcessGuid")), actorImage: parent);
                o.With("image", image).With("parent_image", parent).With("sha256", sha)
                 .With("original_file_name", Get(d, "OriginalFileName")).With("company", Get(d, "Company"))
                 .With("integrity_level", Get(d, "IntegrityLevel"));
                if (!isRoblox && _roblox.IsRobloxImage(parent)) o.With("note", "proses anak dari Roblox");
                return o;
            }
            case 5:
            {
                var image = Get(d, "Image");
                var guid = Get(d, "ProcessGuid");
                if (!_roblox.IsRobloxImage(image) && !_actors.Contains(guid)) return null;
                var pid = Int(Get(d, "ProcessId"));
                var id = _registry.Resolve(pid, guid, time) ?? new ProcessIdentity(pid, null, guid);
                _registry.MarkExited(id, time);
                return New(EventTypes.ProcessTerminateObserved, source, time, origin, subject: id, subjectImage: image)
                    .With("image", image);
            }
            case 3:
            {
                var image = Get(d, "Image");
                var guid = Get(d, "ProcessGuid");
                if (!_roblox.IsRobloxImage(image) && !_actors.Contains(guid)) return null;
                var pid = Int(Get(d, "ProcessId"));
                return New(EventTypes.NetworkConnectionObserved, source, time, origin,
                        subject: _registry.Resolve(pid, guid, time) ?? new ProcessIdentity(pid, null, guid), subjectImage: image)
                    .With("protocol", Get(d, "Protocol")).With("initiated", Get(d, "Initiated"))
                    .With("destination_ip", Get(d, "DestinationIp")).With("destination_port", Get(d, "DestinationPort"))
                    .With("destination_hostname", Get(d, "DestinationHostname"));
            }
            case 6:
            {
                var loaded = Get(d, "ImageLoaded");
                var sha = Sha256Of(Get(d, "Hashes"));
                if (origin == EventOrigin.Historical && _indicators.MatchSha256(sha) is null && _indicators.MatchFileName(loaded) is null)
                    return null;
                return New(EventTypes.DriverLoadObserved, source, time, origin)
                    .With("image_loaded", loaded).With("sha256", sha).With("signed", Get(d, "Signed"))
                    .With("signature", Get(d, "Signature")).With("signature_status", Get(d, "SignatureStatus"));
            }
            case 7:
            {
                var image = Get(d, "Image");
                if (!_roblox.IsRobloxImage(image)) return null;
                var pid = Int(Get(d, "ProcessId"));
                var guid = Get(d, "ProcessGuid");
                return New(EventTypes.ImageLoadObserved, source, time, origin,
                        subject: _registry.Resolve(pid, guid, time) ?? new ProcessIdentity(pid, null, guid), subjectImage: image)
                    .With("image_loaded", Get(d, "ImageLoaded")).With("sha256", Sha256Of(Get(d, "Hashes")))
                    .With("signed", Get(d, "Signed")).With("signature", Get(d, "Signature"))
                    .With("signature_status", Get(d, "SignatureStatus")).With("company", Get(d, "Company"))
                    .With("original_file_name", Get(d, "OriginalFileName"));
            }
            case 8:
            case 10:
            {
                var target = Get(d, "TargetImage");
                if (!_roblox.IsRobloxImage(target)) return null;
                var sourceGuid = Get(d, eventId == 8 ? "SourceProcessGuid" : "SourceProcessGUID");
                var targetGuid = Get(d, eventId == 8 ? "TargetProcessGuid" : "TargetProcessGUID");
                if (eventId == 10 && sourceGuid is not null && string.Equals(sourceGuid, targetGuid, StringComparison.OrdinalIgnoreCase))
                    return null; // proses mengakses dirinya sendiri
                var sourcePid = Int(Get(d, "SourceProcessId"));
                var targetPid = Int(Get(d, "TargetProcessId"));
                var sourceImage = Get(d, "SourceImage");
                var sameImage = _selfImage is not null && string.Equals(sourceImage, _selfImage, StringComparison.OrdinalIgnoreCase);
                // Live: PID sendiri (PID tidak bisa dipakai ulang selama checker hidup). Historis: sesi checker sebelumnya dari exe yang sama.
                var isSelf = origin is EventOrigin.Live or EventOrigin.Simulation
                    ? sourcePid == _selfPid && (_selfImage is null || sameImage)
                    : sameImage;
                var o = New(eventId == 8 ? EventTypes.RemoteThreadObserved : EventTypes.ProcessAccessObserved, source, time,
                    isSelf ? EventOrigin.CheckerSelf : origin,
                    subject: _registry.Resolve(targetPid, targetGuid, time) ?? new ProcessIdentity(targetPid, null, targetGuid),
                    subjectImage: target,
                    actor: _registry.Resolve(sourcePid, sourceGuid, time) ?? new ProcessIdentity(sourcePid, null, sourceGuid),
                    actorImage: sourceImage);
                if (eventId == 8)
                {
                    o.With("new_thread_id", Get(d, "NewThreadId")).With("start_address", Get(d, "StartAddress"))
                     .With("start_module", Get(d, "StartModule")).With("start_function", Get(d, "StartFunction"));
                    if (!isSelf) _actors.Add(sourceGuid);
                }
                else
                {
                    var access = Get(d, "GrantedAccess");
                    var trace = Get(d, "CallTrace");
                    o.With("granted_access", access)
                     .With("call_trace_has_unknown", trace is null ? null : trace.Contains("UNKNOWN", StringComparison.OrdinalIgnoreCase) ? "yes" : "no");
                    if (!isSelf && RuleEngine.IsWriteCapable(access)) _actors.Add(sourceGuid);
                }
                return o;
            }
            case 17:
            case 18:
            {
                var image = Get(d, "Image");
                var guid = Get(d, "ProcessGuid");
                var pipe = Get(d, "PipeName");
                if (!_roblox.IsRobloxImage(image) && !_actors.Contains(guid) && _indicators.MatchPipe(pipe) is null) return null;
                var pid = Int(Get(d, "ProcessId"));
                return New(eventId == 17 ? EventTypes.PipeCreated : EventTypes.PipeConnected, source, time, origin,
                        subject: _registry.Resolve(pid, guid, time) ?? new ProcessIdentity(pid, null, guid), subjectImage: image)
                    .With("pipe_name", pipe);
            }
            case 25:
            {
                var image = Get(d, "Image");
                if (!_roblox.IsRobloxImage(image)) return null;
                var pid = Int(Get(d, "ProcessId"));
                var guid = Get(d, "ProcessGuid");
                return New(EventTypes.ProcessTamperingObserved, source, time, origin,
                        subject: _registry.Resolve(pid, guid, time) ?? new ProcessIdentity(pid, null, guid), subjectImage: image)
                    .With("type", Get(d, "Type"));
            }
            default:
                return null;
        }
    }

    /// <summary>Windows Security 4688 (process creation). Hanya historis. CommandLine sengaja tidak dibaca.</summary>
    public Observation? MapSecurity4688(IReadOnlyDictionary<string, string?> d, DateTimeOffset recordTime)
    {
        var image = Get(d, "NewProcessName");
        var parent = Get(d, "ParentProcessName");
        var relevant = _roblox.IsRobloxImage(image) || _roblox.IsRobloxImage(parent) || _indicators.MatchFileName(image) is not null;
        if (!relevant) return null;
        var o = New(EventTypes.ProcessCreateObserved, "Security/4688", recordTime, EventOrigin.Historical,
            subject: new ProcessIdentity(HexInt(Get(d, "NewProcessId")), recordTime), subjectImage: image,
            actor: new ProcessIdentity(HexInt(Get(d, "ProcessId")), null), actorImage: parent);
        return o.With("image", image).With("parent_image", parent);
    }

    public static readonly string[] Security4688Fields = ["NewProcessId", "NewProcessName", "ProcessId", "ParentProcessName"];

    private static Observation New(string type, string source, DateTimeOffset time, EventOrigin origin,
        ProcessIdentity? subject = null, string? subjectImage = null, ProcessIdentity? actor = null, string? actorImage = null) =>
        new()
        {
            EventType = type,
            Source = source,
            EventTime = time,
            Origin = origin,
            Subject = subject,
            SubjectImage = subjectImage,
            Actor = actor,
            ActorImage = actorImage,
        };

    private static string? Get(IReadOnlyDictionary<string, string?> d, string key) =>
        d.TryGetValue(key, out var v) && !string.IsNullOrEmpty(v) ? v : null;

    private static int Int(string? s) => int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? v : -1;

    private static int HexInt(string? s)
    {
        if (s is null) return -1;
        var v = s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? s[2..] : s;
        return int.TryParse(v, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var r) ? r : -1;
    }

    public static DateTimeOffset? ParseUtc(string? s)
    {
        if (s is null) return null;
        return DateTime.TryParseExact(s, ["yyyy-MM-dd HH:mm:ss.fff", "yyyy-MM-dd HH:mm:ss"], CultureInfo.InvariantCulture,
            DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var dt)
            ? new DateTimeOffset(dt, TimeSpan.Zero).ToLocalTime()
            : null;
    }

    public static string? Sha256Of(string? hashes)
    {
        if (hashes is null) return null;
        foreach (var part in hashes.Split(','))
        {
            var p = part.Trim();
            if (p.StartsWith("SHA256=", StringComparison.OrdinalIgnoreCase)) return p[7..];
        }
        return null;
    }
}
