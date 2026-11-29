using RobloxChecker.Core.Model;
using RobloxChecker.Core.Pipeline;
using RobloxChecker.Core.Session;

namespace RobloxChecker.Tests;

/// <summary>Semua fixture di sini sintetis (SIMULASI). Tidak menyentuh Roblox asli.</summary>
internal sealed class TempDir : IDisposable
{
    public TempDir() => Directory.CreateDirectory(Path);
    public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "rc_test_" + Guid.NewGuid().ToString("N"));
    public string File(string name) => System.IO.Path.Combine(Path, name);

    public void Dispose()
    {
        try { Directory.Delete(Path, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}

internal sealed class FakeProcessSource : IProcessSource
{
    public List<RawProcess> Processes { get; } = [];
    public bool Throw { get; set; }
    public IReadOnlyList<RawProcess> Snapshot() => Throw ? throw new InvalidOperationException("SIMULASI snapshot gagal") : Processes.ToList();
}

internal sealed class FakeInspector : IProcessInspector
{
    public Dictionary<int, ProcessDetails> Details { get; } = new();
    public ProbeStatus ModuleStatus { get; set; } = ProbeStatus.AccessDenied;
    public List<ModuleInfo> Modules { get; } = [];

    public ProbeResult<ProcessDetails> GetDetails(int pid) =>
        Details.TryGetValue(pid, out var d) ? ProbeResult<ProcessDetails>.Ok(d) : ProbeResult<ProcessDetails>.Fail(ProbeStatus.AccessDenied, "SIMULASI");

    public ProbeResult<IReadOnlyList<ModuleInfo>> GetModules(int pid, int maxModules) =>
        ModuleStatus == ProbeStatus.Ok
            ? ProbeResult<IReadOnlyList<ModuleInfo>>.Ok(Modules.ToList())
            : ProbeResult<IReadOnlyList<ModuleInfo>>.Fail(ModuleStatus, "SIMULASI akses ditolak");

    public ProbeResult<MemoryMapSummary> GetMemoryMap(int pid, int maxRegions, TimeSpan budget, CancellationToken ct) =>
        ProbeResult<MemoryMapSummary>.Fail(ProbeStatus.AccessDenied, "SIMULASI");
}

/// <summary>Sumber live yang menyuntikkan observasi sintetis lewat callback.</summary>
internal sealed class ScriptedSource(string name, Action<SourceContext> script) : IEventSource
{
    public string Name => name;
    public FeatureState Start(SourceContext context, CancellationToken ct)
    {
        script(context);
        return FeatureState.Active("SIMULASI");
    }
    public void Dispose() { }
}

internal static class BusExtensions
{
    public static List<Observation> DrainAll(this EventBus bus)
    {
        var list = new List<Observation>();
        while (bus.Reader.TryRead(out var o)) list.Add(o);
        return list;
    }

    public static async Task<List<Observation>> WaitFor(this EventBus bus, Func<List<Observation>, bool> done, TimeSpan timeout)
    {
        var list = new List<Observation>();
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            list.AddRange(bus.DrainAll());
            if (done(list)) return list;
            await Task.Delay(50);
        }
        return list;
    }
}
