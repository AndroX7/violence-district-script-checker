using System.Globalization;
using RobloxChecker.Core.Analysis;
using RobloxChecker.Core.Files;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Pipeline;
using RobloxChecker.Core.Report;

namespace RobloxChecker.Core.Session;

/// <summary>
/// Satu-satunya konsumen EventBus: dedup → klasifikasi → tulis laporan → korelasi → minta enrichment.
/// Tidak membuat task per event. Housekeeping (flush, ringkasan duplikat, MONITORING_GAP) jalan tiap tick.
/// </summary>
public sealed class Processor
{
    private static readonly TimeSpan Tick = TimeSpan.FromMilliseconds(250);
    private const int MaxBatch = 512;

    private readonly EventBus _bus;
    private readonly RuleEngine _rules;
    private readonly Deduplicator _dedup;
    private readonly Correlator? _correlator;
    private readonly ReportWriter _writer;
    private readonly ReportFormatter _formatter;
    private readonly HashWorker _hash;
    private readonly SummaryCollector _summary;
    private readonly Action<string> _console;
    private readonly TimeSpan _lateTolerance;
    private readonly List<Deduplicator.Entry> _expired = [];
    private long _nextId;
    private long _hashRejectedReported;

    public Processor(EventBus bus, RuleEngine rules, Deduplicator dedup, Correlator? correlator, ReportWriter writer,
        ReportFormatter formatter, HashWorker hash, SummaryCollector summary, Action<string> console, TimeSpan lateTolerance)
    {
        _bus = bus;
        _rules = rules;
        _dedup = dedup;
        _correlator = correlator;
        _writer = writer;
        _formatter = formatter;
        _hash = hash;
        _summary = summary;
        _console = console;
        _lateTolerance = lateTolerance;
    }

    public long Processed { get; private set; }
    public IPersistenceInspector? Persistence { get; set; }
    /// <summary>Korelasi sinyal executor per pelaku (aktif di semua mode).</summary>
    public ExecutorCorrelator? Executor { get; init; }
    public bool PersistenceEnabled { get; set; }
    public bool ModuleHashingEnabled { get; set; } = true;
    /// <summary>Mode --simulate: semua observasi live diberi label SIMULASI.</summary>
    public bool SimulationMode { get; init; }
    public event Action<string>? WriterFailed;

    public string NextEventId() => "E" + Interlocked.Increment(ref _nextId).ToString("D6", CultureInfo.InvariantCulture);

    public async Task RunAsync(CancellationToken ct)
    {
        Task<bool>? wait = null;
        while (!ct.IsCancellationRequested)
        {
            DrainBatch();
            Housekeeping(DateTimeOffset.Now);
            wait ??= _bus.Reader.WaitToReadAsync(ct).AsTask();
            try
            {
                var done = await Task.WhenAny(wait, Task.Delay(Tick, ct)).ConfigureAwait(false);
                if (done == wait)
                {
                    if (!await wait.ConfigureAwait(false)) break; // channel selesai
                    wait = null;
                }
            }
            catch (OperationCanceledException) { break; }
        }
    }

    /// <summary>Setelah collector berhenti: habiskan antrean dengan batas waktu.</summary>
    public void Drain(TimeSpan timeout)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline && _bus.Reader.TryPeek(out _)) DrainBatch();
        var left = _bus.Depth;
        if (left > 0)
        {
            WriteGap(DateTimeOffset.Now, "antrean belum habis saat batas waktu shutdown", left, "Processor");
        }
        Housekeeping(DateTimeOffset.Now);
        _dedup.Flush(_expired);
        WriteRepeats();
    }

    private void DrainBatch()
    {
        for (var i = 0; i < MaxBatch && _bus.Reader.TryRead(out var o); i++)
        {
            Handle(o);
            Processed++;
        }
    }

    internal void Handle(Observation o)
    {
        var now = DateTimeOffset.Now;
        if (SimulationMode && o.Origin == EventOrigin.Live) o.Origin = EventOrigin.Simulation;
        if (o.EnrichesEventId is null)
        {
            if (o.Origin is EventOrigin.Live or EventOrigin.Simulation or EventOrigin.CheckerSelf && o.ReceivedTime - o.EventTime > _lateTolerance)
                o.With("late_by", ((int)(o.ReceivedTime - o.EventTime).TotalSeconds).ToString(CultureInfo.InvariantCulture) + "s");

            var duplicateOf = _dedup.CheckDuplicate(o, NextEventId, _expired);
            if (duplicateOf is not null)
            {
                if (o.HashPath is not null && o.HashPurpose == HashPurpose.FileChange)
                    _hash.TryEnqueue(new HashJob(o.HashPath, duplicateOf, o.HashPurpose, EventTypes.FileIdentity, ScopeOf(o)));
                return;
            }
            WriteRepeats();
        }

        if (o.EventType == EventTypes.RobloxUpdateDetected) _rules.NoteRobloxUpdate(o.EventTime);
        var verdict = _rules.Classify(o);
        Write(o, verdict.Severity, verdict.Interpretation);

        if (o.EnrichesEventId is null && o.HashPath is not null && (o.HashPurpose != HashPurpose.Module || ModuleHashingEnabled))
            _hash.TryEnqueue(new HashJob(o.HashPath, o.EventId!, o.HashPurpose, EnrichmentTypeFor(o.HashPurpose), ScopeOf(o)));

        if (_correlator is not null && o.EnrichesEventId is null)
        {
            foreach (var derived in _correlator.Add(o, now))
            {
                WriteDerived(derived);
                CorrelateExecutor(derived);
            }
        }
        if (o.EnrichesEventId is null) CorrelateExecutor(o);
        RequestPersistence(o, verdict.Severity);
    }

    private void CorrelateExecutor(Observation o)
    {
        if (Executor is null) return;
        foreach (var derived in Executor.Add(o)) WriteDerived(derived);
    }

    private void WriteDerived(Observation derived)
    {
        derived.EventId = NextEventId();
        var v = _rules.Classify(derived);
        Write(derived, v.Severity, v.Interpretation);
        RequestPersistence(derived, v.Severity);
    }

    private void RequestPersistence(Observation o, Severity severity)
    {
        if (!PersistenceEnabled || Persistence is null || severity < Severity.Review || o.Origin == EventOrigin.CheckerSelf) return;
        var id = o.EventId ?? o.EnrichesEventId;
        if (id is null) return;
        var path = o.ActorImage ?? (o.Get("sha256") is not null ? o.Get("path") ?? o.Get("image_loaded") : null);
        if (path is not null) Persistence.RequestLookup(path, id);
    }

    private static string ScopeOf(Observation o) =>
        o.Get("scope") ?? o.HashPurpose switch
        {
            HashPurpose.Module => "module",
            HashPurpose.ProcessImage => "process_image",
            _ => "roblox_install",
        };

    private static string EnrichmentTypeFor(HashPurpose p) => p switch
    {
        HashPurpose.ProcessImage => EventTypes.ProcessIdentityInfo,
        HashPurpose.Module => EventTypes.ModuleIdentity,
        _ => EventTypes.FileIdentity,
    };

    private void Write(Observation o, Severity severity, string interpretation)
    {
        var line = _formatter.Format(o, severity, interpretation, DateTimeOffset.Now);
        var ok = _writer.WriteLine(line, urgent: severity == Severity.High);
        _summary.Record(o, severity, interpretation, written: ok);
        if (severity >= Severity.Review && o.Category is not EventCategory.Coverage && o.Origin != EventOrigin.CheckerSelf)
            _console($"[{ReportFormatter.SeverityText(severity)}] {o.EventId ?? o.EnrichesEventId} {o.EventType}: {Shorten(interpretation)}");
        if (_writer.Failed) WriterFailed?.Invoke(_writer.FailureReason ?? "unknown");
    }

    private void Housekeeping(DateTimeOffset now)
    {
        _dedup.Expire(now, _expired);
        WriteRepeats();

        var drops = _bus.TakeNewDrops();
        if (drops > 0) WriteGap(now, "antrean event penuh; event dibuang", drops, "EventBus");

        var skipped = _bus.TakeNewEnrichmentSkips();
        var hashRejected = _hash.Rejected;
        skipped += hashRejected - _hashRejectedReported;
        _hashRejectedReported = hashRejected;
        if (skipped > 0) WriteGap(now, "enrichment (hash/tanda tangan) dilewati karena beban/antrean penuh", skipped, "HashWorker");

        _writer.FlushIfDue();
    }

    private void WriteGap(DateTimeOffset now, string reason, long count, string source)
    {
        var o = new Observation { EventType = EventTypes.MonitoringGap, Source = source, EventTime = now, Category = EventCategory.Coverage };
        o.With("reason", reason).With("count", count.ToString(CultureInfo.InvariantCulture));
        o.EventId = NextEventId();
        var v = _rules.Classify(o);
        Write(o, v.Severity, v.Interpretation);
    }

    private void WriteRepeats()
    {
        if (_expired.Count == 0) return;
        foreach (var e in _expired)
        {
            var o = new Observation
            {
                EventType = EventTypes.Repeat,
                Source = e.First.Source,
                EventTime = e.LastSeen,
                Origin = e.First.Origin,
                Category = EventCategory.Session,
                Subject = e.First.Subject,
                EventId = e.EventId,
            };
            o.With("of_type", e.First.EventType).With("count", e.Count.ToString(CultureInfo.InvariantCulture))
             .With("first", Time.Iso(e.FirstSeen)).With("last", Time.Iso(e.LastSeen));
            Write(o, Severity.Info, "Event identik digabung; lihat baris pertama dengan EventId yang sama untuk detail dan severity.");
            _summary.RecordRepeat(e.First, e.Count);
        }
        _expired.Clear();
    }

    private static string Shorten(string s) => s.Length <= 140 ? s : s[..137] + "...";
}
