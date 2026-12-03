using RobloxChecker.Core.Analysis;
using RobloxChecker.Core.Config;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Pipeline;
using RobloxChecker.Core.Report;
using RobloxChecker.Core.Session;
using Xunit;

namespace RobloxChecker.Tests;

/// <summary>
/// Thread tanpa file modul, manipulasi jaringan (proxy, root certificate, driver lag switch, VPN), pengaitan named pipe,
/// checker yang dibekukan, dan cakupan sesi. Semua fixture SIMULASI.
/// </summary>
public class DetectionExtensionTests
{
    private const int RobloxPid = 9;
    private static readonly RuleEngine Rules = new(IndicatorSet.Empty);
    private static readonly DateTimeOffset Now = DateTimeOffset.Now;

    private static Dictionary<int, (ProcessIdentity, string?)> Roblox() => new()
    {
        [RobloxPid] = (new ProcessIdentity(RobloxPid, Now.AddMinutes(-5)), @"C:\SIM\RobloxPlayerBeta.exe"),
    };

    // ---------------- Thread start ----------------

    [Fact]
    public void Thread_classify_ignores_image_and_groups_private_by_allocation_base()
    {
        var threads = new List<ThreadStartInfo>
        {
            new(1, 0x7FF600001000, "image", 0x7FF600000000, 0x20),
            new(2, 0x1F200001000, "private", 0x1F200000000, 0x40),
            new(3, 0x1F200002000, "private", 0x1F200000000, 0x40),
            new(4, 0x2A000000100, "mapped", 0x2A000000000, 0x20),
            new(5, 0, null),
        };
        var groups = ThreadStartScanner.Classify(threads, null, out var undetermined);
        Assert.Equal(0, undetermined);
        Assert.Equal(2, groups.Count);
        Assert.Equal(2, groups.Single(g => g.Region == "private").Threads.Count);
        Assert.Single(groups, g => g.Region == "mapped");
    }

    [Fact]
    public void Thread_classify_falls_back_to_module_ranges_when_region_unreadable()
    {
        var modules = new List<ModuleInfo> { new(@"C:\SIM\RobloxPlayerBeta.exe", 0x7FF600000000, 0x100000) };
        var threads = new List<ThreadStartInfo> { new(1, 0x7FF600001000), new(2, 0x1F200001234) };
        var groups = ThreadStartScanner.Classify(threads, modules, out _);
        var g = Assert.Single(groups);
        Assert.Equal("outside_modules", g.Region);
        Assert.Equal(0x1F200000000UL, g.AllocationBase);

        ThreadStartScanner.Classify(threads, null, out var undetermined);
        Assert.Equal(2, undetermined);
    }

    [Fact]
    public void Thread_scanner_reports_each_group_once_and_unavailable_once()
    {
        var bus = new EventBus(256);
        var insp = new FakeInspector { ThreadStatus = ProbeStatus.Ok };
        insp.Threads.Add(new ThreadStartInfo(7, 0x1F200001000, "private", 0x1F200000000, 0x40));
        var scanner = new ThreadStartScanner(insp, bus);
        scanner.Scan(Now, Roblox());
        scanner.Scan(Now.AddSeconds(30), Roblox());
        var e = Assert.Single(bus.DrainAll());
        Assert.Equal(EventTypes.RobloxThreadUnbackedStart, e.EventType);
        Assert.Contains("sebelum checker", e.Get("seen"));
        Assert.Equal(Severity.Review, Rules.Classify(e).Severity);

        var denied = new ThreadStartScanner(new FakeInspector { ThreadStatus = ProbeStatus.AccessDenied }, bus);
        denied.Scan(Now, Roblox());
        denied.Scan(Now, Roblox());
        var u = Assert.Single(bus.DrainAll());
        Assert.Equal(EventTypes.CheckUnavailable, u.EventType);
        Assert.Equal("thread_start", u.Get("check"));
    }

    // ---------------- Proxy ----------------

    [Theory]
    [InlineData("127.0.0.1:8888", "127.0.0.1", 8888)]
    [InlineData("http=localhost:8080;https=localhost:8080", "localhost", 8080)]
    [InlineData("socks=[::1]:1080", "::1", 1080)]
    [InlineData("http://proxy.corp.example:3128/", "proxy.corp.example", 3128)]
    public void Proxy_server_parsing(string server, string host, int port)
    {
        var e = Assert.IsType<NetworkScanner.ProxyEndpoint>(NetworkScanner.ParseProxyServer(server).First());
        Assert.Equal(host, e.Host);
        Assert.Equal(port, e.Port);
    }

    [Fact]
    public void Local_proxy_is_review_and_remote_proxy_is_info_without_address()
    {
        var local = NetworkScanner.ProxyObservation(Now, new ProxySetting("WinINet (pengguna)", true, "127.0.0.1:8888", null, null))!;
        Assert.Equal("yes", local.Get("local"));
        Assert.Equal(Severity.Review, Rules.Classify(local).Severity);

        var remote = NetworkScanner.ProxyObservation(Now, new ProxySetting("WinINet (pengguna)", true, "proxy.corp.example:3128", "http://wpad.corp.example/p.pac", null))!;
        Assert.Equal(Severity.Info, Rules.Classify(remote).Severity);
        Assert.DoesNotContain(remote.Evidence, kv => kv.Value.Contains("corp.example", StringComparison.Ordinal));

        Assert.Null(NetworkScanner.ProxyObservation(Now, new ProxySetting("WinINet (pengguna)", false, "127.0.0.1:8888", null, null)));
    }

    private sealed class FakeNetwork : INetworkConfigSource
    {
        public List<ProxySetting> ProxyList { get; } = [];
        public List<RootCertInfo> Certs { get; } = [];
        public List<NetworkAdapterInfo> AdapterList { get; } = [];
        public ProbeResult<IReadOnlyList<ProxySetting>> Proxies() => ProbeResult<IReadOnlyList<ProxySetting>>.Ok(ProxyList.ToList());
        public ProbeResult<IReadOnlyList<RootCertInfo>> RootCertificates() => ProbeResult<IReadOnlyList<RootCertInfo>>.Ok(Certs.ToList());
        public ProbeResult<IReadOnlyList<NetworkAdapterInfo>> Adapters() => ProbeResult<IReadOnlyList<NetworkAdapterInfo>>.Ok(AdapterList.ToList());
    }

    private sealed class FakeTcp(params TcpConnection[] rows) : IConnectionSource
    {
        public ProbeResult<IReadOnlyList<TcpConnection>> SnapshotTcp() => ProbeResult<IReadOnlyList<TcpConnection>>.Ok(rows);
    }

    private sealed class FakeDrivers : IDriverSource
    {
        public List<DriverInfo> Active { get; } = [];
        public ProbeResult<IReadOnlyList<DriverInfo>> ActiveDrivers() => ProbeResult<IReadOnlyList<DriverInfo>>.Ok(Active.ToList());
        public ProbeResult<uint> CodeIntegrityOptions() => ProbeResult<uint>.Ok(1);
    }

    [Fact]
    public void Local_proxy_names_the_listening_program_and_is_reported_once()
    {
        var bus = new EventBus(256);
        var net = new FakeNetwork();
        net.ProxyList.Add(new ProxySetting("WinINet (pengguna)", true, "127.0.0.1:8888", null, null));
        var insp = new FakeInspector();
        insp.Details[500] = new ProcessDetails(@"C:\Users\SIM\AppData\Local\Programs\Fiddler\Fiddler.exe", Now);
        var scanner = new NetworkScanner(bus, net, null, () => true, new FakeTcp(new TcpConnection(500, "127.0.0.1", 8888, "0.0.0.0", 0, "LISTEN")), insp);
        scanner.Scan(Now);
        scanner.Scan(Now.AddSeconds(10));
        var e = Assert.Single(bus.DrainAll(), o => o.EventType == EventTypes.SystemProxyConfigured);
        Assert.EndsWith("Fiddler.exe", e.Get("listener_image"));
        Assert.Equal("yes", e.Get("roblox_running"));
    }

    // ---------------- Root certificate ----------------

    [Fact]
    public void Interception_cert_matched_once_across_stores_and_recent_user_root_is_context()
    {
        var certs = new List<RootCertInfo>
        {
            new(@"CurrentUser\Root", "CN=DO_NOT_TRUST_FiddlerRoot, O=DO_NOT_TRUST", "CN=DO_NOT_TRUST_FiddlerRoot, O=DO_NOT_TRUST", "AA11", Now.AddDays(-2), Now.AddYears(5)),
            new(@"LocalMachine\Root", "CN=DO_NOT_TRUST_FiddlerRoot, O=DO_NOT_TRUST", "CN=DO_NOT_TRUST_FiddlerRoot, O=DO_NOT_TRUST", "AA11", Now.AddDays(-2), Now.AddYears(5)),
            new(@"CurrentUser\Root", "CN=My Dev Root", "CN=My Dev Root", "BB22", Now.AddDays(-3), Now.AddYears(1)),
            new(@"CurrentUser\Root", "CN=Old Self Root", "CN=Old Self Root", "CC33", Now.AddYears(-2), Now.AddYears(1)),
            new(@"LocalMachine\Root", "CN=Microsoft Root Certificate Authority 2011", "CN=Microsoft Root Certificate Authority 2011", "DD44", Now.AddYears(-10), Now.AddYears(10)),
        };
        var list = NetworkScanner.CertObservations(Now, certs);
        Assert.Equal(2, list.Count);
        var fiddler = list.Single(o => o.Get("kind") == "interception_tool");
        Assert.Contains("LocalMachine", fiddler.Get("store"));
        Assert.Contains("CurrentUser", fiddler.Get("store"));
        Assert.Equal(Severity.Review, Rules.Classify(fiddler).Severity);
        var recent = list.Single(o => o.Get("kind") == "recent_user_root");
        Assert.Equal("BB22", recent.Get("thumbprint"));
        Assert.Equal(Severity.Info, Rules.Classify(recent).Severity);
    }

    // ---------------- Driver pengatur paket ----------------

    [Fact]
    public void Traffic_tool_matched_by_service_name_or_file_product()
    {
        Assert.Equal("WinDivert", NetworkScanner.TrafficToolOf(new DriverInfo("WinDivert14", null), null)!.Tool);
        Assert.Equal("NetLimiter", NetworkScanner.TrafficToolOf(new DriverInfo("nldrv", null), null)!.Tool);
        Assert.Equal("WinDivert", NetworkScanner.TrafficToolOf(new DriverInfo("xyzfilt", @"C:\x.sys"), "WinDivert 2.2 driver")!.Tool);
        Assert.Null(NetworkScanner.TrafficToolOf(new DriverInfo("e1d68x64", @"C:\Windows\System32\drivers\e1d.sys"), "Intel(R) Gigabit Adapter"));
    }

    [Fact]
    public void Traffic_driver_loaded_during_session_is_marked_and_review()
    {
        using var dir = new TempDir();
        var sys = dir.File("WinDivert64.sys");
        File.WriteAllText(sys, "SIMULASI");
        var bus = new EventBus(256);
        var drivers = new FakeDrivers();
        drivers.Active.Add(new DriverInfo("e1d68x64", null));
        var scanner = new NetworkScanner(bus, null, drivers, () => true, productOf: _ => null);
        scanner.Scan(Now);
        Assert.Empty(bus.DrainAll());
        drivers.Active.Add(new DriverInfo("WinDivert", sys));
        scanner.Scan(Now.AddSeconds(10));
        var e = Assert.Single(bus.DrainAll());
        Assert.Equal(EventTypes.NetworkTrafficTool, e.EventType);
        Assert.Equal("dimuat selama sesi", e.Get("when"));
        Assert.Equal(Severity.Review, Rules.Classify(e).Severity);
    }

    // ---------------- VPN ----------------

    [Fact]
    public void Vpn_adapter_reported_as_context_and_builtin_tunnels_ignored()
    {
        var adapters = new List<NetworkAdapterInfo>
        {
            new("Ethernet", "Intel Ethernet", "Ethernet", true),
            new("Teredo", "Teredo Tunneling Pseudo-Interface", "Tunnel", true),
            new("wg0", "WireGuard Tunnel", "Unknown", true),
            new("OpenVPN", "TAP-Windows Adapter V9", "Ethernet", false),
        };
        var o = NetworkScanner.VpnObservation(Now, adapters)!;
        Assert.Equal("1", o.Get("count"));
        Assert.Contains("WireGuard", o.Get("adapters"));
        Assert.Equal(Severity.Info, Rules.Classify(o).Severity);
        Assert.Null(NetworkScanner.VpnObservation(Now, adapters.Take(2).ToList()));
    }

    // ---------------- Named pipe ----------------

    private static ExecutorSignalScanner.RecentProcess Candidate(int pid, string name) =>
        new(new ProcessIdentity(pid, Now.AddSeconds(-5)), $@"C:\Users\SIM\Downloads\{name}", name, Now.AddSeconds(-5));

    [Fact]
    public void Pipe_attributed_to_single_new_process_and_benign_names_skipped()
    {
        var pipes = new List<string> { "mojo.1234.5678", "discord-ipc-0", "a7f3c2_bridge" };
        var one = Assert.Single(PipeAttributor.Attribute(Now, pipes, [Candidate(300, "tool.exe")]));
        Assert.Equal(300, one.Actor!.Pid);
        Assert.Equal("a7f3c2_bridge", one.Get("pipes"));
        Assert.Equal(Severity.Info, Rules.Classify(one).Severity);

        var many = Assert.Single(PipeAttributor.Attribute(Now, pipes, [Candidate(300, "a.exe"), Candidate(301, "b.exe")]));
        Assert.Null(many.Actor);

        Assert.Empty(PipeAttributor.Attribute(Now, ["mojo.1.2", "chrome.sync.1"], [Candidate(300, "tool.exe")]));
        Assert.Empty(PipeAttributor.Attribute(Now, ["a7f3c2_bridge"], []));
    }

    private static Observation Actor(string type, int pid = 300, params (string, string)[] evidence)
    {
        var o = new Observation
        {
            EventType = type, Source = "SIM", EventTime = Now, Actor = new ProcessIdentity(pid, Now.AddMinutes(-1)),
            ActorImage = @"C:\Users\SIM\Downloads\tool.exe", Subject = new ProcessIdentity(RobloxPid, Now.AddMinutes(-5)),
        };
        foreach (var (k, v) in evidence) o.With(k, v);
        return o;
    }

    private static List<Observation> Correlate(params Observation[] events)
    {
        var corr = new ExecutorCorrelator();
        var n = 0;
        var findings = new List<Observation>();
        foreach (var e in events)
        {
            e.EventId = "E" + ++n;
            findings.AddRange(corr.Add(e));
        }
        return findings;
    }

    [Fact]
    public void Pipe_signal_strengthens_but_never_reaches_high_on_its_own()
    {
        var pipe = () => Actor(EventTypes.PipeNearNewProcess);
        Assert.Empty(Correlate(pipe(), Actor(EventTypes.UnsignedUserProcess)));

        var withFolder = Correlate(pipe(), Actor(EventTypes.ExecutorFolderPattern));
        Assert.Equal("review", Assert.Single(withFolder).Get("level"));
        Assert.Contains("P:", withFolder[0].Get("signals"));

        var withWrite = Correlate(pipe(), Actor(EventTypes.ProcessHandleToRoblox, evidence: ("granted_access", "0x1F3FFF")));
        Assert.Equal("review", Assert.Single(withWrite).Get("level"));

        var strong = Correlate(Actor(EventTypes.ProcessHandleToRoblox, evidence: ("granted_access", "0x1F3FFF")), Actor(EventTypes.ExecutorFolderPattern), pipe());
        Assert.Equal("high", strong.Last().Get("level"));
    }

    // ---------------- Stall & cakupan ----------------

    [Fact]
    public void Stall_rule_is_review_only_while_roblox_runs()
    {
        var running = new Observation { EventType = EventTypes.CheckerStalled, Source = "Session", EventTime = Now }.With("gap_seconds", "40").With("roblox_running", "yes");
        var idle = new Observation { EventType = EventTypes.CheckerStalled, Source = "Session", EventTime = Now }.With("gap_seconds", "40").With("roblox_running", "no");
        Assert.Equal(Severity.Review, Rules.Classify(running).Severity);
        Assert.Equal(Severity.Info, Rules.Classify(idle).Severity);
    }

    private static string ReadShared(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        return new StreamReader(fs).ReadToEnd();
    }

    [Fact]
    public async Task Session_reports_unbacked_thread_coverage_and_a_frozen_checker()
    {
        using var dir = new TempDir();
        var cfg = new CheckerConfig { ProcessReconcileSeconds = 5, StallFactor = 2, FastTickSeconds = 1, ModuleRecheckSeconds = 15 };
        cfg.Normalize();
        using var writer = ReportWriter.CreateNew(dir.Path, DateTimeOffset.Now, 4 << 20, 64 * 1024, TimeSpan.FromMilliseconds(200));
        var src = new FakeProcessSource();
        src.Processes.Add(new RawProcess(RobloxPid, 1, "RobloxPlayerBeta.exe"));
        // Panggilan snapshot ke-3 dibekukan 11 dtk: meniru thread checker yang di-suspend saat Roblox berjalan.
        src.DelayOnCall = n => n == 3 ? TimeSpan.FromSeconds(11) : TimeSpan.Zero;
        var insp = new FakeInspector { ThreadStatus = ProbeStatus.Ok };
        insp.Details[RobloxPid] = new ProcessDetails(dir.File("RobloxPlayerBeta.exe"), DateTimeOffset.Now.AddMinutes(-3));
        insp.Threads.Add(new ThreadStartInfo(1, 0x7FF600001000, "image", 0x7FF600000000, 0x20));
        insp.Threads.Add(new ThreadStartInfo(2, 0x1F200001000, "private", 0x1F200000000, 0x40));
        var platform = new PlatformServices { ProcessSource = src, ProcessInspector = insp };
        using var session = new CheckerSession(new SessionOptions { Mode = CheckerMode.Basic, Config = cfg, Simulation = true, Duration = TimeSpan.FromSeconds(24) },
            platform, writer, _ => { });
        var result = await session.RunAsync(CancellationToken.None);
        Assert.True(session.Cycles > 0);

        var text = ReadShared(writer.Path);
        Assert.Contains(EventTypes.RobloxThreadUnbackedStart, text);
        Assert.Contains(EventTypes.CheckerStalled, text);
        Assert.Contains(EventTypes.SessionCoverage, text);
        Assert.Contains("roblox_started_before_checker=yes", text);
        Assert.Contains("thread_start: active", text);
        Assert.Contains("pemeriksaan sempat berhenti 1x", text);
        Assert.Equal(Conclusion.IndicationsToReview, result.Conclusion);
    }
}
