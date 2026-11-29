using RobloxChecker.Core.Analysis;
using RobloxChecker.Core.Config;
using RobloxChecker.Core.Files;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Pipeline;
using RobloxChecker.Core.Session;
using Xunit;

namespace RobloxChecker.Tests;

/// <summary>Sinyal executor tanpa nama program. Semua fixture SIMULASI.</summary>
public class ExecutorSignalTests
{
    private const int RobloxPid = 9;
    private const int ExecPid = 77;
    private static readonly RobloxMatcher Matcher = new(new CheckerConfig().RobloxProcessNames);

    private sealed class FakeConnections(params TcpConnection[] rows) : IConnectionSource
    {
        public ProbeResult<IReadOnlyList<TcpConnection>> SnapshotTcp() => ProbeResult<IReadOnlyList<TcpConnection>>.Ok(rows);
    }

    private sealed class FakeHandles(params ProcessHandleInfo[] handles) : IHandleSource
    {
        public List<int> Unresolved { get; } = [];
        public ProbeResult<HandleScanResult> FindProcessHandles(IReadOnlyCollection<int> targetPids, uint accessMask) =>
            ProbeResult<HandleScanResult>.Ok(new HandleScanResult(handles.Where(h => (h.GrantedAccess & accessMask) != 0).ToList(), "SIMULASI", Unresolved));
    }

    private sealed class FakeSignatures(string status) : ISignatureVerifier
    {
        public bool IsAvailable => true;
        public SignatureInfo Verify(string path) => new(status, null);
    }

    private static TempDir ExecutorFolder(out string exe, params string[] subdirs)
    {
        var dir = new TempDir();
        foreach (var s in subdirs) Directory.CreateDirectory(Path.Combine(dir.Path, s));
        exe = dir.File("SomeTool.exe");
        File.WriteAllText(exe, "SIMULASI");
        return dir;
    }

    private static Dictionary<int, (ProcessIdentity, string?)> Roblox() =>
        new() { [RobloxPid] = (new ProcessIdentity(RobloxPid, DateTimeOffset.Now.AddMinutes(-5)), @"C:\SIM\RobloxPlayerBeta.exe") };

    [Fact]
    public void Folder_pattern_needs_autoexec_and_workspace_or_monaco()
    {
        using (var d = ExecutorFolder(out var exe, "autoexec", "workspace"))
            Assert.NotNull(ExecutorSignalScanner.MatchExecutorFolder(exe));
        using (var d = ExecutorFolder(out var exe, "workspace", Path.Combine("bin", "Monaco")))
            Assert.Contains("monaco", ExecutorSignalScanner.MatchExecutorFolder(exe)!.Markers);
        using (var d = ExecutorFolder(out var exe, "workspace"))
            Assert.Null(ExecutorSignalScanner.MatchExecutorFolder(exe));            // satu penanda saja tidak cukup
        using (var d = ExecutorFolder(out var exe, "scripts", "monaco-editor"))
            Assert.Null(ExecutorSignalScanner.MatchExecutorFolder(exe));            // editor kode biasa
    }

    [Fact]
    public void Folder_pattern_checks_parent_of_bin_folder()
    {
        using var d = ExecutorFolder(out _, "autoexec", "workspace", "bin");
        var exe = Path.Combine(d.Path, "bin", "helper.exe");
        File.WriteAllText(exe, "SIMULASI");
        Assert.Equal(d.Path, ExecutorSignalScanner.MatchExecutorFolder(exe)!.Root);
    }

    [Fact]
    public void Loopback_peer_found_in_both_directions_and_ignores_system_and_self()
    {
        var table = new List<TcpConnection>
        {
            new(ExecPid, "127.0.0.1", 6969, "0.0.0.0", 0, "LISTEN"),
            new(RobloxPid, "127.0.0.1", 50001, "127.0.0.1", 6969, "ESTABLISHED"),
            new(RobloxPid, "127.0.0.1", 7000, "0.0.0.0", 0, "LISTEN"),
            new(88, "127.0.0.1", 50002, "127.0.0.1", 7000, "ESTABLISHED"),
            new(4, "127.0.0.1", 445, "0.0.0.0", 0, "LISTEN"),
            new(RobloxPid, "127.0.0.1", 50003, "127.0.0.1", 445, "ESTABLISHED"),
            new(RobloxPid, "10.0.0.2", 50004, "203.0.113.1", 6969, "ESTABLISHED"),   // bukan loopback
        };
        var hits = ExecutorSignalScanner.FindLoopbackPeers(table, [RobloxPid], selfPid: 1);
        Assert.Equal(2, hits.Count);
        Assert.Contains(hits, h => h.PeerPid == ExecPid && h.RobloxIsClient && h.ServicePort == 6969);
        Assert.Contains(hits, h => h.PeerPid == 88 && !h.RobloxIsClient && h.ServicePort == 7000);
    }

    [Fact]
    public void Scanner_emits_folder_and_ipc_signals_and_correlator_raises_review_then_high()
    {
        using var d = ExecutorFolder(out var exe, "autoexec", "workspace");
        File.WriteAllText(Path.Combine(d.Path, "autoexec", "a.lua"), "print('SIMULASI')");
        var bus = new EventBus(1024);
        var inspector = new FakeInspector();
        inspector.Details[ExecPid] = new ProcessDetails(exe, DateTimeOffset.Now.AddMinutes(-1));
        var conns = new FakeConnections(
            new(ExecPid, "127.0.0.1", 6969, "0.0.0.0", 0, "LISTEN"),
            new(RobloxPid, "127.0.0.1", 50001, "127.0.0.1", 6969, "ESTABLISHED"));
        var cfg = new CheckerConfig();
        using var vault = new TempDir();
        using var scripts = new ExecutorScriptCollector(bus, cfg, vault.Path, () => true);
        var scanner = new ExecutorSignalScanner(inspector, conns, new NullSignatureVerifier(), Matcher, bus, scripts, selfPid: 1);
        var snapshot = new List<RawProcess> { new(RobloxPid, 1, "RobloxPlayerBeta.exe"), new(ExecPid, 1, "SomeTool.exe") };

        scanner.Scan(DateTimeOffset.Now, snapshot, Roblox());
        scanner.Scan(DateTimeOffset.Now, snapshot, Roblox());   // tidak dobel
        var events = bus.DrainAll();
        Assert.Single(events, e => e.EventType == EventTypes.ExecutorFolderPattern);
        var ipc = Assert.Single(events, e => e.EventType == EventTypes.LocalIpcToRoblox);
        Assert.Equal(ExecPid, ipc.Actor!.Pid);
        var script = Assert.Single(events, e => e.EventType == EventTypes.ExecutorScriptCaptured);
        Assert.Equal("autoexec", script.Get("kind"));

        var corr = new ExecutorCorrelator();
        var n = 0;
        var findings = new List<Observation>();
        foreach (var e in events)
        {
            e.EventId = "E" + ++n;
            findings.AddRange(corr.Add(e));
        }
        var review = Assert.Single(findings);
        Assert.Equal("review", review.Get("level"));
        Assert.Equal(Severity.Review, new RuleEngine(IndicatorSet.Empty).Classify(review).Severity);

        var access = new Observation
        {
            EventType = EventTypes.ProcessAccessObserved, Source = "SIMULASI", EventTime = DateTimeOffset.Now, EventId = "E99",
            Actor = new ProcessIdentity(ExecPid, null, "{SIM-GUID}"), ActorImage = exe,
            Subject = new ProcessIdentity(RobloxPid, null), SubjectImage = @"C:\SIM\RobloxPlayerBeta.exe",
        }.With("granted_access", "0x1FFFFF");
        var high = Assert.Single(corr.Add(access));
        Assert.Equal(Severity.High, new RuleEngine(IndicatorSet.Empty).Classify(high).Severity);
        Assert.Empty(corr.Add(access));                          // tingkat tidak naik lagi
    }

    [Fact]
    public void Single_signal_or_unsigned_context_does_not_correlate()
    {
        var corr = new ExecutorCorrelator();
        Observation Sig(string type, string id) => new()
        {
            EventType = type, Source = "SIMULASI", EventTime = DateTimeOffset.Now, EventId = id,
            Actor = new ProcessIdentity(ExecPid, null), ActorImage = @"C:\SIM\tool.exe",
        };
        Assert.Empty(corr.Add(Sig(EventTypes.ExecutorFolderPattern, "E1")));
        Assert.Empty(corr.Add(Sig(EventTypes.UnsignedUserProcess, "E2")));
        Assert.Empty(corr.Add(Sig(EventTypes.ExecutorFolderPattern, "E3")));
    }

    [Fact]
    public void Unsigned_user_process_only_for_new_process_while_roblox_runs()
    {
        using var d = new TempDir();
        var dl = Path.Combine(d.Path, "Downloads");
        Directory.CreateDirectory(dl);
        var exe = Path.Combine(dl, "x.exe").Replace('/', '\\');   // lokasi dinilai dari teks path
        var bus = new EventBus(256);
        var inspector = new FakeInspector();
        inspector.Details[50] = new ProcessDetails(exe, DateTimeOffset.Now);
        var scanner = new ExecutorSignalScanner(inspector, null, new FakeSignatures("NotSigned"), Matcher, bus, null, selfPid: 1);

        scanner.Scan(DateTimeOffset.Now, [new(RobloxPid, 1, "RobloxPlayerBeta.exe")], Roblox());        // snapshot awal
        scanner.Scan(DateTimeOffset.Now, [new(RobloxPid, 1, "RobloxPlayerBeta.exe"), new(50, 1, "x.exe")], Roblox());
        var o = Assert.Single(bus.DrainAll(), e => e.EventType == EventTypes.UnsignedUserProcess);
        Assert.Equal(Severity.Info, new RuleEngine(IndicatorSet.Empty).Classify(o).Severity);
    }

    [Fact]
    public async Task Script_collector_copies_content_and_tracks_session_writes_and_deletes()
    {
        using var root = new TempDir();
        using var vault = new TempDir();
        Directory.CreateDirectory(root.File("autoexec"));
        Directory.CreateDirectory(root.File("workspace"));
        Directory.CreateDirectory(root.File("monaco"));
        File.WriteAllText(Path.Combine(root.Path, "autoexec", "farm.lua"), "-- SIMULASI\nwhile true do end");
        File.WriteAllText(Path.Combine(root.Path, "monaco", "vendor.txt"), "bukan script pengguna");
        File.WriteAllText(Path.Combine(root.Path, "readme.md"), "bukan ekstensi script");
        var bus = new EventBus(256);
        using var c = new ExecutorScriptCollector(bus, new CheckerConfig(), vault.Path, () => true);

        Assert.True(c.Register(root.Path, new ProcessIdentity(ExecPid, null), root.File("tool.exe")));
        Assert.False(c.Register(Path.Combine(root.Path, "workspace"), null, null));   // tercakup root yang sama
        var first = bus.DrainAll().Where(e => e.EventType == EventTypes.ExecutorScriptCaptured).ToList();
        var inv = Assert.Single(first);
        Assert.Equal("autoexec", inv.Get("kind"));
        Assert.Equal("full", inv.Get("copied"));
        var copied = Path.Combine(Path.GetDirectoryName(vault.Path)!, inv.Get("vault_file")!);
        Assert.Equal("-- SIMULASI\nwhile true do end", File.ReadAllText(copied));
        Assert.Contains("while true do end", inv.Get("preview"));

        var tmp = Path.Combine(root.Path, "workspace", "tmp.luau");
        await File.WriteAllTextAsync(tmp, "print('SIMULASI sementara')");
        var during = await bus.WaitFor(l => l.Any(e => e.EventType == EventTypes.ExecutorScriptCaptured), TimeSpan.FromSeconds(10));
        var live = Assert.Single(during, e => e.EventType == EventTypes.ExecutorScriptCaptured);
        Assert.NotEqual("inventory", live.Get("trigger"));
        Assert.Equal(Severity.Review, new RuleEngine(IndicatorSet.Empty).Classify(live).Severity);

        File.Delete(tmp);
        var deleted = await bus.WaitFor(l => l.Any(e => e.EventType == EventTypes.ExecutorScriptDeleted), TimeSpan.FromSeconds(10));
        Assert.Contains(deleted, e => e.EventType == EventTypes.ExecutorScriptDeleted && e.Get("last_sha256") is not null);
    }

    [Fact]
    public void Script_collector_respects_size_cap_and_disabled_flag()
    {
        using var root = new TempDir();
        using var vault = new TempDir();
        File.WriteAllText(root.File("big.lua"), new string('x', 10 * 1024));
        var bus = new EventBus(64);
        using (var c = new ExecutorScriptCollector(bus, new CheckerConfig { ExecutorScriptMaxKiB = 4 }, vault.Path, () => false))
        {
            c.Register(root.Path, null, null);
            var o = Assert.Single(bus.DrainAll(), e => e.EventType == EventTypes.ExecutorScriptCaptured);
            Assert.StartsWith("sebagian (4096 dari 10240", o.Get("copied"));
            Assert.Equal(Severity.Info, new RuleEngine(IndicatorSet.Empty).Classify(o).Severity);
        }
        using (var c = new ExecutorScriptCollector(bus, new CheckerConfig { CaptureExecutorScripts = false }, vault.Path, () => false))
            Assert.False(c.Register(root.Path, null, null));
    }

    [Fact]
    public void Kind_comes_from_folder_name_not_executor_name()
    {
        Assert.Equal("autoexec", ExecutorScriptCollector.KindOf(Path.Combine("AutoExec", "a.lua")));
        Assert.Equal("editor_tab", ExecutorScriptCollector.KindOf(Path.Combine("bin", "tabs", "1.txt")));
        Assert.Equal("other", ExecutorScriptCollector.KindOf("a.lua"));
    }

    [Fact]
    public void External_executor_handle_with_write_rights_correlates_with_unsigned_even_if_started_before_checker()
    {
        const string loader = @"C:\Users\SIM\Downloads\loader.exe";
        var bus = new EventBus(256);
        var inspector = new FakeInspector();
        inspector.Details[ExecPid] = new ProcessDetails(loader, DateTimeOffset.Now.AddHours(-1));
        // VM_READ | VM_WRITE | VM_OPERATION | QUERY_INFORMATION: pola executor external (baca/tulis memori dari luar).
        var handles = new FakeHandles(new ProcessHandleInfo(ExecPid, RobloxPid, 0x0438));
        var scanner = new ExecutorSignalScanner(inspector, new FakeConnections(), new FakeSignatures("NotSigned"), Matcher, bus, null, selfPid: 1, handles);
        var snapshot = new List<RawProcess> { new(RobloxPid, 1, "RobloxPlayerBeta.exe"), new(ExecPid, 1, "loader.exe") };

        scanner.Scan(DateTimeOffset.Now, snapshot, Roblox());   // loader sudah ada di snapshot awal
        scanner.Scan(DateTimeOffset.Now, snapshot, Roblox());   // tidak dobel
        var events = bus.DrainAll();
        var handle = Assert.Single(events, e => e.EventType == EventTypes.ProcessHandleToRoblox);
        Assert.Equal(ExecPid, handle.Actor!.Pid);
        Assert.Equal(RobloxPid, handle.Subject!.Pid);
        Assert.Equal("0x438", handle.Get("granted_access"));
        Assert.Equal("VM_OPERATION|VM_READ|VM_WRITE|QUERY_INFORMATION", handle.Get("rights"));
        var rules = new RuleEngine(IndicatorSet.Empty);
        Assert.Equal(Severity.Review, rules.Classify(handle).Severity);
        Assert.Single(events, e => e.EventType == EventTypes.UnsignedUserProcess);
        Assert.Equal(1, scanner.HandleMatches);

        var corr = new ExecutorCorrelator();
        var n = 0;
        var findings = new List<Observation>();
        foreach (var e in events)
        {
            e.EventId = "E" + ++n;
            findings.AddRange(corr.Add(e));
        }
        var review = Assert.Single(findings);
        Assert.Equal("review", review.Get("level"));
        Assert.Contains("D:", review.Get("signals"));
        Assert.Contains("C:", review.Get("signals"));
        Assert.Equal(Severity.Review, rules.Classify(review).Severity);
    }

    [Fact]
    public void Read_only_handle_is_info_when_signed_and_roblox_or_self_owners_are_ignored()
    {
        var bus = new EventBus(256);
        var inspector = new FakeInspector();
        inspector.Details[ExecPid] = new ProcessDetails(@"C:\Program Files\Overlay\overlay.exe", DateTimeOffset.Now.AddHours(-1));
        inspector.Details[12] = new ProcessDetails(@"C:\SIM\RobloxCrashHandler.exe", DateTimeOffset.Now);
        var handles = new FakeHandles(
            new ProcessHandleInfo(ExecPid, RobloxPid, 0x1010),   // QUERY_LIMITED | VM_READ
            new ProcessHandleInfo(12, RobloxPid, 0x1FFFFF),      // proses Roblox sendiri
            new ProcessHandleInfo(1, RobloxPid, 0x1FFFFF),       // checker
            new ProcessHandleInfo(88, RobloxPid, 0x1000));       // query saja: tidak lolos mask
        var scanner = new ExecutorSignalScanner(inspector, null, new FakeSignatures("Valid"), Matcher, bus, null, selfPid: 1, handles);
        var snapshot = new List<RawProcess> { new(RobloxPid, 1, "RobloxPlayerBeta.exe"), new(ExecPid, 1, "overlay.exe"), new(12, RobloxPid, "RobloxCrashHandler.exe") };

        scanner.Scan(DateTimeOffset.Now, snapshot, Roblox());
        var events = bus.DrainAll();
        var handle = Assert.Single(events, e => e.EventType == EventTypes.ProcessHandleToRoblox);
        Assert.Equal(ExecPid, handle.Actor!.Pid);
        Assert.Equal(Severity.Info, new RuleEngine(IndicatorSet.Empty).Classify(handle).Severity);
        Assert.DoesNotContain(events, e => e.EventType == EventTypes.UnsignedUserProcess);

        handle.EventId = "E1";
        Assert.Empty(new ExecutorCorrelator().Add(handle));   // E sendirian tidak berkorelasi
    }

    [Fact]
    public void Read_only_handle_from_unsigned_process_is_review_and_unresolved_owner_is_coverage()
    {
        var bus = new EventBus(256);
        var inspector = new FakeInspector();
        inspector.Details[ExecPid] = new ProcessDetails(@"D:\Tools\esp.exe", DateTimeOffset.Now.AddHours(-1));
        var handles = new FakeHandles(new ProcessHandleInfo(ExecPid, RobloxPid, 0x0010));
        handles.Unresolved.Add(55);
        var scanner = new ExecutorSignalScanner(inspector, null, new FakeSignatures("NotSigned"), Matcher, bus, null, selfPid: 1, handles);

        scanner.Scan(DateTimeOffset.Now, [new(RobloxPid, 1, "RobloxPlayerBeta.exe"), new(ExecPid, 1, "esp.exe"), new(55, 1, "elevated.exe")], Roblox());
        var events = bus.DrainAll();
        var handle = Assert.Single(events, e => e.EventType == EventTypes.ProcessHandleToRoblox);
        Assert.Equal(Severity.Review, new RuleEngine(IndicatorSet.Empty).Classify(handle).Severity);
        var gap = Assert.Single(events, e => e.EventType == EventTypes.CheckUnavailable);
        Assert.Equal("process_handles_owner", gap.Get("check"));
        Assert.Equal("55", gap.Get("pid"));

        var corr = new ExecutorCorrelator();
        var n = 0;
        var findings = events.SelectMany(e => { e.EventId = "E" + ++n; return corr.Add(e); }).ToList();
        Assert.Equal("review", Assert.Single(findings).Get("level"));   // E + C
    }
}
