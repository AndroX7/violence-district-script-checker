using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Runtime.Versioning;
using RobloxChecker.Core.Mapping;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Session;

namespace RobloxChecker.Windows;

[SupportedOSPlatform("windows")]
internal static class EventLogHelpers
{
    public static Dictionary<int, EventLogPropertySelector> Selectors(IReadOnlyDictionary<int, string[]> fields) =>
        fields.ToDictionary(kv => kv.Key, kv => new EventLogPropertySelector(
            kv.Value.Select(name => $"Event/EventData/Data[@Name='{name}']").ToArray()));

    public static Dictionary<string, string?> Extract(EventLogRecord record, EventLogPropertySelector selector, string[] names)
    {
        var values = record.GetPropertyValues(selector);
        var d = new Dictionary<string, string?>(names.Length, StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < names.Length && i < values.Count; i++)
            d[names[i]] = values[i] switch
            {
                null => null,
                string s => s,
                IFormattable f => f.ToString(null, CultureInfo.InvariantCulture),
                var o => o.ToString(),
            };
        return d;
    }

    /// <summary>API + tipe exception + HRESULT apa adanya, tanpa menebak penyebab.</summary>
    public static string Err(string api, Exception e) => $"{api} gagal: {e.GetType().Name} HRESULT 0x{e.HResult:X8}: {e.Message}";

    /// <summary>Cek ketersediaan log tanpa mengubah konfigurasi apa pun.</summary>
    public static FeatureState? CheckLog(string logName, string missingText)
    {
        var api = $"EventLogConfiguration(\"{logName}\")";
        try
        {
            using var cfg = new EventLogConfiguration(logName);
            return cfg.IsEnabled ? null : FeatureState.Unavailable($"log {logName} nonaktif (IsEnabled=false; checker tidak mengaktifkannya)");
        }
        catch (EventLogNotFoundException e) { return FeatureState.Unavailable($"{missingText}; {Err(api, e)}"); }
        catch (UnauthorizedAccessException e) { return FeatureState.Unavailable($"{Err(api, e)} (biasanya butuh Administrator atau grup Event Log Readers)"); }
        catch (EventLogException e) { return FeatureState.Unavailable(Err(api, e)); }
    }

    public static string IdFilter(IEnumerable<int> ids) => string.Join(" or ", ids.Select(i => $"EventID={i}"));
}

/// <summary>
/// Event Sysmon live via EventLogWatcher (event-driven, tanpa polling). Sysmon tidak dipasang atau dikonfigurasi oleh checker.
/// Ada batas laju pemrosesan; kelebihan dihitung dan dilaporkan sebagai MONITORING_GAP.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class SysmonLiveSource : IEventSource
{
    private readonly Lock _lock = new();
    private EventLogWatcher? _watcher;
    private SourceContext? _ctx;
    private Dictionary<int, EventLogPropertySelector>? _selectors;
    private long _second;
    private int _inSecond;
    private long _skippedPending;
    private long _errors;

    public string Name => "sysmon";

    public FeatureState Start(SourceContext context, CancellationToken ct)
    {
        var problem = EventLogHelpers.CheckLog(SysmonMapper.LogName, "Sysmon tidak terpasang (checker tidak memasangnya)");
        if (problem is not null) return problem;
        _ctx = context;
        _selectors = EventLogHelpers.Selectors(SysmonMapper.FieldsByEvent);
        var query = new EventLogQuery(SysmonMapper.LogName, PathType.LogName,
            $"*[System[({EventLogHelpers.IdFilter(SysmonMapper.FieldsByEvent.Keys)})]]");
        try
        {
            _watcher = new EventLogWatcher(query);
            _watcher.EventRecordWritten += OnEvent;
            _watcher.Enabled = true;
        }
        catch (Exception e) when (e is UnauthorizedAccessException or EventLogException)
        {
            _watcher?.Dispose();
            _watcher = null;
            return FeatureState.Unavailable(EventLogHelpers.Err("EventLogWatcher.Enabled=true", e));
        }
        return FeatureState.Active($"event ID {string.Join(",", SysmonMapper.FieldsByEvent.Keys)} jika diaktifkan di konfigurasi Sysmon; " +
                                   $"maks {context.Config.SysmonMaxEventsPerSecond}/dtk; event yang tidak diaktifkan Sysmon tidak terlihat");
    }

    private void OnEvent(object? sender, EventRecordWrittenEventArgs e)
    {
        using var record = e.EventRecord as EventLogRecord;
        var ctx = _ctx!;
        if (e.EventException is not null)
        {
            Interlocked.Increment(ref _errors);
            PublishGap(ctx, EventLogHelpers.Err("EventLogWatcher.EventRecordWritten", e.EventException), null);
            return;
        }
        if (record is null) return;

        long skipped = 0;
        lock (_lock)
        {
            var sec = Environment.TickCount64 / 1000;
            if (sec != _second)
            {
                _second = sec;
                _inSecond = 0;
                skipped = _skippedPending;
                _skippedPending = 0;
            }
            if (++_inSecond > ctx.Config.SysmonMaxEventsPerSecond)
            {
                _skippedPending++;
                return;
            }
        }
        if (skipped > 0) PublishGap(ctx, "batas laju Sysmon terlampaui; event tidak diproses", skipped);

        try
        {
            var id = record.Id;
            if (!_selectors!.TryGetValue(id, out var selector)) return;
            var data = EventLogHelpers.Extract(record, selector, SysmonMapper.FieldsByEvent[id]);
            var o = ctx.Mapper.Map(id, data, record.TimeCreated is { } t ? new DateTimeOffset(t) : DateTimeOffset.Now, EventOrigin.Live);
            if (o is not null) ctx.Bus.TryPublish(o);
        }
        catch (Exception ex) when (ex is EventLogException or InvalidOperationException or UnauthorizedAccessException)
        {
            // Tidak dibuang diam-diam: setiap kegagalan parsing dicatat sebagai gap (digabung oleh dedup).
            Interlocked.Increment(ref _errors);
            PublishGap(ctx, EventLogHelpers.Err("EventLogRecord.GetPropertyValues", ex), 1);
        }
    }

    private static void PublishGap(SourceContext ctx, string reason, long? count)
    {
        var o = new Observation { EventType = EventTypes.MonitoringGap, Source = "Sysmon", EventTime = DateTimeOffset.Now, Category = EventCategory.Coverage };
        o.With("reason", reason).With("count", count?.ToString(CultureInfo.InvariantCulture));
        ctx.Bus.TryPublish(o);
    }

    public void Dispose()
    {
        if (_watcher is null) return;
        _watcher.Enabled = false;
        _watcher.EventRecordWritten -= OnEvent;
        _watcher.Dispose();
        _watcher = null;
        long pending;
        lock (_lock) { pending = _skippedPending; _skippedPending = 0; }
        if (pending > 0 && _ctx is not null) PublishGap(_ctx, "batas laju Sysmon terlampaui; event tidak diproses", pending);
    }
}

/// <summary>
/// Baca log historis (Sysmon atau Security 4688) dalam rentang waktu terbatas, terbaru dulu, dengan batas jumlah.
/// Hasil ditandai HISTORICAL. Backpressure: menunggu kalau antrean sudah setengah penuh.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class HistoricalLogSource : IEventSource
{
    private readonly bool _security;
    private volatile bool _disposed;

    private HistoricalLogSource(bool security) => _security = security;

    public static HistoricalLogSource Sysmon() => new(false);
    public static HistoricalLogSource Security4688() => new(true);

    public string Name => _security ? "security_4688" : "sysmon";

    public FeatureState Start(SourceContext ctx, CancellationToken ct)
    {
        var logName = _security ? "Security" : SysmonMapper.LogName;
        var problem = EventLogHelpers.CheckLog(logName, _security ? "log Security tidak tersedia" : "Sysmon tidak terpasang");
        if (problem is not null) return Coverage(ctx, logName, problem.Detail, 0, 0, null, null, false, problem);

        var cfg = ctx.Config;
        if (cfg.HistoricalLookbackHours == 0) return FeatureState.Off("HistoricalLookbackHours = 0");
        var ms = (long)TimeSpan.FromHours(cfg.HistoricalLookbackHours).TotalMilliseconds;
        var ids = _security ? [4688] : new[] { 1, 6, 8, 10, 25 };
        var query = new EventLogQuery(logName, PathType.LogName,
            $"*[System[({EventLogHelpers.IdFilter(ids)}) and TimeCreated[timediff(@SystemTime) <= {ms}]]]")
        { ReverseDirection = true };

        var selectors = _security
            ? new Dictionary<int, EventLogPropertySelector> { [4688] = new(SysmonMapper.Security4688Fields.Select(n => $"Event/EventData/Data[@Name='{n}']").ToArray()) }
            : EventLogHelpers.Selectors(SysmonMapper.FieldsByEvent);

        int scanned = 0, kept = 0;
        DateTimeOffset? newest = null, oldest = null;
        var truncated = false;
        try
        {
            using var reader = new EventLogReader(query);
            while (!ct.IsCancellationRequested && !_disposed)
            {
                using var record = reader.ReadEvent() as EventLogRecord;
                if (record is null) break;
                if (scanned >= cfg.HistoricalMaxScanned || kept >= cfg.HistoricalMaxKept) { truncated = true; break; }
                scanned++;
                var time = record.TimeCreated is { } t ? new DateTimeOffset(t) : DateTimeOffset.Now;
                newest ??= time;
                oldest = time;
                if (!selectors.TryGetValue(record.Id, out var selector)) continue;

                Observation? o;
                if (_security)
                {
                    o = ctx.Mapper.MapSecurity4688(EventLogHelpers.Extract(record, selector, SysmonMapper.Security4688Fields), time);
                }
                else
                {
                    o = ctx.Mapper.Map(record.Id, EventLogHelpers.Extract(record, selector, SysmonMapper.FieldsByEvent[record.Id]), time, EventOrigin.Historical);
                }
                if (o is null) continue;
                while (ctx.Bus.Depth > ctx.Bus.Capacity / 2 && !ct.IsCancellationRequested) Thread.Sleep(50);
                ctx.Bus.TryPublish(o);
                kept++;
            }
        }
        catch (Exception e) when (e is UnauthorizedAccessException or EventLogException)
        {
            var state = FeatureState.Unavailable(EventLogHelpers.Err($"EventLogReader(\"{logName}\").ReadEvent", e));
            return Coverage(ctx, logName, state.Detail, scanned, kept, newest, oldest, truncated, state);
        }

        var note = scanned == 0
            ? (_security ? "tidak ada event 4688 (audit process creation mungkin tidak aktif)" : "tidak ada event Sysmon pada rentang ini")
            : null;
        return Coverage(ctx, logName, note, scanned, kept, newest, oldest, truncated,
            FeatureState.Active($"dibaca {scanned} event, relevan {kept}, rentang {cfg.HistoricalLookbackHours} jam{(truncated ? ", DIPOTONG oleh batas" : "")}"));
    }

    private FeatureState Coverage(SourceContext ctx, string log, string? note, int scanned, int kept,
        DateTimeOffset? newest, DateTimeOffset? oldest, bool truncated, FeatureState state)
    {
        var o = new Observation
        {
            EventType = EventTypes.HistoricalCoverage,
            Source = _security ? "Security/4688" : "Sysmon",
            EventTime = DateTimeOffset.Now,
            Category = EventCategory.Coverage,
            Origin = EventOrigin.Historical,
        };
        o.With("log", log).With("lookback_hours", ctx.Config.HistoricalLookbackHours.ToString(CultureInfo.InvariantCulture))
         .With("scanned", scanned.ToString(CultureInfo.InvariantCulture)).With("relevant", kept.ToString(CultureInfo.InvariantCulture))
         .With("newest", newest is { } n ? Time.Iso(n) : null).With("oldest_read", oldest is { } od ? Time.Iso(od) : null)
         .With("truncated", truncated ? "yes" : "no").With("status", state.Text).With("note", note);
        ctx.Bus.TryPublish(o);
        return state;
    }

    public void Dispose() => _disposed = true;
}
