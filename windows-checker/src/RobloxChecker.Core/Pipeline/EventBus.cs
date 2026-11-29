using System.Threading.Channels;
using RobloxChecker.Core.Model;

namespace RobloxChecker.Core.Pipeline;

/// <summary>
/// Antrean terbatas untuk semua observasi. Penuh = event dibuang dan dihitung, lalu processor
/// menulis MONITORING_GAP. Enrichment ditolak lebih awal (di atas 75%) supaya observasi inti diprioritaskan.
/// </summary>
public sealed class EventBus
{
    private readonly Channel<Observation> _channel;
    private long _accepted;
    private long _dropped;
    private long _droppedReported;
    private long _enrichmentSkipped;
    private long _enrichmentSkippedReported;

    public EventBus(int capacity)
    {
        Capacity = capacity;
        _channel = Channel.CreateBounded<Observation>(new BoundedChannelOptions(capacity)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
        });
    }

    public int Capacity { get; }
    public int Depth => _channel.Reader.Count;
    public long Accepted => Interlocked.Read(ref _accepted);
    public long Dropped => Interlocked.Read(ref _dropped);
    public long EnrichmentSkipped => Interlocked.Read(ref _enrichmentSkipped);
    public ChannelReader<Observation> Reader => _channel.Reader;

    public bool TryPublish(Observation observation)
    {
        if (_channel.Writer.TryWrite(observation))
        {
            Interlocked.Increment(ref _accepted);
            return true;
        }
        Interlocked.Increment(ref _dropped);
        return false;
    }

    public bool TryPublishEnrichment(Observation observation)
    {
        if (Depth >= Capacity * 3 / 4)
        {
            Interlocked.Increment(ref _enrichmentSkipped);
            return false;
        }
        return TryPublish(observation);
    }

    /// <summary>Jumlah event yang dibuang sejak pemanggilan terakhir.</summary>
    public long TakeNewDrops()
    {
        var total = Dropped;
        var delta = total - _droppedReported;
        _droppedReported = total;
        return delta;
    }

    public long TakeNewEnrichmentSkips()
    {
        var total = EnrichmentSkipped;
        var delta = total - _enrichmentSkippedReported;
        _enrichmentSkippedReported = total;
        return delta;
    }

    public void Complete() => _channel.Writer.TryComplete();
}
