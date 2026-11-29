using System.Diagnostics;

namespace RobloxChecker.Core.Monitoring;

public sealed record ResourceSample(
    DateTimeOffset Time, string Phase, double CpuPercent, long PrivateBytes, long WorkingSet,
    int QueueDepth, long Processed, long Dropped, long ReportBytes);

public sealed class PhaseStats
{
    public int Samples { get; private set; }
    public double CpuSum { get; private set; }
    public double CpuMax { get; private set; }
    public long PrivateMax { get; private set; }
    public long WorkingSetMax { get; private set; }
    public int QueueMax { get; private set; }
    public long QueueSum { get; private set; }
    public double PrivateSum { get; private set; }
    public double WorkingSetSum { get; private set; }
    public double CpuAvg => Samples == 0 ? 0 : CpuSum / Samples;
    public double QueueAvg => Samples == 0 ? 0 : (double)QueueSum / Samples;
    public double PrivateAvg => Samples == 0 ? 0 : PrivateSum / Samples;
    public double WorkingSetAvg => Samples == 0 ? 0 : WorkingSetSum / Samples;

    public void Add(ResourceSample s)
    {
        Samples++;
        CpuSum += s.CpuPercent;
        CpuMax = Math.Max(CpuMax, s.CpuPercent);
        PrivateMax = Math.Max(PrivateMax, s.PrivateBytes);
        WorkingSetMax = Math.Max(WorkingSetMax, s.WorkingSet);
        QueueMax = Math.Max(QueueMax, s.QueueDepth);
        QueueSum += s.QueueDepth;
        PrivateSum += s.PrivateBytes;
        WorkingSetSum += s.WorkingSet;
    }
}

public enum ShedAction { None, Throttle, Resume, TrimCaches, DisableOptional, StopSession }

/// <summary>
/// Ukur resource checker sendiri (bukan Sysmon/EventLog service/sistem). CPU dalam persen dari total kapasitas semua core.
/// Menyimpan agregat per fase + rolling window terbatas, bukan seluruh riwayat sampel.
/// </summary>
public sealed class ResourceMonitor : IDisposable
{
    private readonly Process _self = Process.GetCurrentProcess();
    private readonly ResourceSample?[] _window;
    private int _windowIndex;
    private TimeSpan _lastCpu;
    private DateTimeOffset _lastTime;
    private int _hardStreak;
    private bool _throttled;
    private DateTimeOffset _throttleUntil;
    private bool _optionalDisabled;
    private DateTimeOffset _lastTrim = DateTimeOffset.MinValue;

    private readonly double _cpuSoftLimit;
    private readonly long _memSoft;
    private readonly long _memHard;

    public ResourceMonitor(int windowSamples, double cpuSoftLimitPercent, int memSoftMiB, int memHardMiB)
    {
        _window = new ResourceSample?[Math.Max(1, windowSamples)];
        _cpuSoftLimit = cpuSoftLimitPercent;
        _memSoft = memSoftMiB * 1024L * 1024L;
        _memHard = memHardMiB * 1024L * 1024L;
        _self.Refresh();
        _lastCpu = _self.TotalProcessorTime;
        _lastTime = DateTimeOffset.UtcNow;
    }

    public Dictionary<string, PhaseStats> Phases { get; } = new(StringComparer.Ordinal);
    public ResourceSample? Last { get; private set; }
    public bool Throttled => _throttled;
    public bool PrivateBytesSupported { get; private set; } = true;
    public string? LastShedReason { get; private set; }

    public ResourceSample Sample(string phase, int queueDepth, long processed, long dropped, long reportBytes)
    {
        _self.Refresh();
        var now = DateTimeOffset.UtcNow;
        var cpu = _self.TotalProcessorTime;
        var wall = (now - _lastTime).TotalMilliseconds;
        var cpuPct = wall <= 0 ? 0 : (cpu - _lastCpu).TotalMilliseconds / wall / Environment.ProcessorCount * 100.0;
        _lastCpu = cpu;
        _lastTime = now;

        var priv = _self.PrivateMemorySize64;
        if (priv == 0) PrivateBytesSupported = false;
        var sample = new ResourceSample(DateTimeOffset.Now, phase, Math.Round(cpuPct, 3), priv, _self.WorkingSet64,
            queueDepth, processed, dropped, reportBytes);
        _window[_windowIndex] = sample;
        _windowIndex = (_windowIndex + 1) % _window.Length;
        if (!Phases.TryGetValue(phase, out var stats)) Phases[phase] = stats = new PhaseStats();
        stats.Add(sample);
        Last = sample;
        return sample;
    }

    public double RollingCpuAverage()
    {
        double sum = 0;
        var n = 0;
        foreach (var s in _window)
        {
            if (s is null) continue;
            sum += s.CpuPercent;
            n++;
        }
        return n == 0 ? 0 : sum / n;
    }

    /// <summary>Keputusan load shedding berdasarkan sampel terakhir. Dipanggil setelah Sample().</summary>
    public ShedAction Evaluate(int queueDepth, int queueCapacity)
    {
        if (Last is null) return ShedAction.None;
        var memory = PrivateBytesSupported ? Last.PrivateBytes : Last.WorkingSet;

        if (memory > _memHard)
        {
            _hardStreak++;
            if (_hardStreak >= 9)
            {
                LastShedReason = $"memori checker > {_memHard / 1048576} MiB selama {_hardStreak} sampel berturut-turut";
                return ShedAction.StopSession;
            }
            if (_hardStreak >= 3 && !_optionalDisabled)
            {
                _optionalDisabled = true;
                LastShedReason = $"memori checker > {_memHard / 1048576} MiB selama 3 sampel";
                return ShedAction.DisableOptional;
            }
        }
        else
        {
            _hardStreak = 0;
        }

        var now = DateTimeOffset.UtcNow;
        // Kosongkan cache paling sering sekali per menit; evaluasi CPU/antrean tetap berjalan di sampel lain.
        if (memory > _memSoft && now - _lastTrim >= TimeSpan.FromMinutes(1))
        {
            _lastTrim = now;
            LastShedReason = $"memori checker > {_memSoft / 1048576} MiB";
            return ShedAction.TrimCaches;
        }

        var cpuAvg = RollingCpuAverage();
        var queueHigh = queueDepth > queueCapacity * 3 / 4;
        if (cpuAvg > _cpuSoftLimit || queueHigh)
        {
            _throttleUntil = now.AddSeconds(60);
            if (!_throttled)
            {
                _throttled = true;
                LastShedReason = queueHigh ? $"antrean event {queueDepth}/{queueCapacity}" : $"CPU rata-rata {cpuAvg:F2}% > {_cpuSoftLimit}%";
                return ShedAction.Throttle;
            }
        }
        else if (_throttled && now >= _throttleUntil)
        {
            _throttled = false;
            LastShedReason = "beban kembali normal";
            return ShedAction.Resume;
        }
        return ShedAction.None;
    }

    public void Dispose() => _self.Dispose();
}
