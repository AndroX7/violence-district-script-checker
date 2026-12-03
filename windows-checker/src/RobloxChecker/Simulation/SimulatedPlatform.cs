using System.Globalization;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Session;

namespace RobloxChecker.Simulation;

/// <summary>
/// Mode --simulate: pipeline asli dengan input sintetis berlabel SIMULASI. Tidak menyentuh instalasi Roblox asli,
/// tidak menjalankan executor, tidak melakukan injection. File dummy dibuat di folder sementara milik checker.
/// </summary>
internal static class SimulatedPlatform
{
    public const int RobloxPid = 4242;
    public const int ExecutorPid = 6100;

    public static PlatformServices Create(string dummyRoot, TimeSpan pidReuseAfter)
    {
        var versionDir = Path.Combine(dummyRoot, "Versions", "version-SIMULASI0001");
        Directory.CreateDirectory(Path.Combine(versionDir, "ClientSettings"));
        File.WriteAllText(Path.Combine(versionDir, "RobloxPlayerBeta.exe"), "SIMULASI: bukan executable sungguhan\n");
        File.WriteAllText(Path.Combine(versionDir, "dummy_component.dll"), "SIMULASI: dll dummy\n");
        File.WriteAllText(Path.Combine(versionDir, "ClientSettings", "ClientAppSettings.json"), "{\"SIMULASI\": true}\n");

        // Folder "executor" sintetis: struktur autoexec/workspace saja, exe-nya file teks biasa. Tidak ada injection.
        var executorDir = Path.Combine(dummyRoot, "SIMULASI_Executor");
        Directory.CreateDirectory(Path.Combine(executorDir, "autoexec"));
        Directory.CreateDirectory(Path.Combine(executorDir, "workspace"));
        Directory.CreateDirectory(Path.Combine(executorDir, "scripts"));
        File.WriteAllText(Path.Combine(executorDir, "sim_executor.exe"), "SIMULASI: bukan executable sungguhan\n");
        File.WriteAllText(Path.Combine(executorDir, "autoexec", "sim_autoexec.lua"), "-- SIMULASI autoexec\nprint('SIMULASI autoexec')\n");
        File.WriteAllText(Path.Combine(executorDir, "scripts", "sim_saved.luau"), "-- SIMULASI script tersimpan\nlocal x = 1\n");

        var exe = Path.Combine(versionDir, "RobloxPlayerBeta.exe");
        var started = DateTimeOffset.Now;
        return new PlatformServices
        {
            ProcessSource = new FakeProcessSource(),
            ProcessInspector = new FakeInspector(exe, Path.Combine(executorDir, "sim_executor.exe"), started, pidReuseAfter),
            ConnectionSource = new FakeConnectionSource(),
            NetworkConfigSource = new FakeNetworkConfig(),
            InstallDirectories = [versionDir],
            VersionRoots = [Path.Combine(dummyRoot, "Versions")],
            InstallDiscoveryNote = "SIMULASI: folder dummy di direktori sementara",
            HistoricalSources = [new FakeHistorySource()],
            LiveSources = [new FakeLiveSource(versionDir, exe, executorDir)],
            ExtraFeatures = { ["simulation"] = FeatureState.Active("data sintetis; tidak ada pemeriksaan sistem sungguhan") },
        };
    }

    /// <summary>Satu proses Roblox palsu; setelah pidReuseAfter, PID yang sama dipakai proses baru (uji PID reuse).</summary>
    private sealed class FakeProcessSource : IProcessSource
    {
        public IReadOnlyList<RawProcess> Snapshot() =>
        [
            new(1000, 4, "explorer.exe"),
            new(RobloxPid, 1000, "RobloxPlayerBeta.exe"),
            new(ExecutorPid, 1000, "sim_executor.exe"),
        ];
    }

    /// <summary>Roblox tersambung ke port localhost milik executor sintetis.</summary>
    private sealed class FakeConnectionSource : IConnectionSource
    {
        public ProbeResult<IReadOnlyList<TcpConnection>> SnapshotTcp() => ProbeResult<IReadOnlyList<TcpConnection>>.Ok(new List<TcpConnection>
        {
            new(ExecutorPid, "127.0.0.1", 6969, "0.0.0.0", 0, "LISTEN"),
            new(ExecutorPid, "127.0.0.1", 6969, "127.0.0.1", 50001, "ESTABLISHED"),
            new(RobloxPid, "127.0.0.1", 50001, "127.0.0.1", 6969, "ESTABLISHED"),
            new(RobloxPid, "192.168.1.10", 50100, "203.0.113.10", 443, "ESTABLISHED"),
        });
    }

    private sealed class FakeInspector(string exe, string executorExe, DateTimeOffset started, TimeSpan pidReuseAfter) : IProcessInspector
    {
        public ProbeResult<ProcessDetails> GetDetails(int pid)
        {
            if (pid == 1000) return ProbeResult<ProcessDetails>.Ok(new ProcessDetails(@"C:\Windows\explorer.exe", started.AddHours(-1)));
            if (pid == ExecutorPid) return ProbeResult<ProcessDetails>.Ok(new ProcessDetails(executorExe, started.AddMinutes(-2)));
            var start = DateTimeOffset.Now - started > pidReuseAfter ? started + pidReuseAfter : started;
            return ProbeResult<ProcessDetails>.Ok(new ProcessDetails(exe, start));
        }

        public ProbeResult<IReadOnlyList<ModuleInfo>> GetModules(int pid, int maxModules) =>
            ProbeResult<IReadOnlyList<ModuleInfo>>.Fail(ProbeStatus.AccessDenied, "SIMULASI: akses ditolak (meniru proteksi anti-cheat)");

        public ProbeResult<MemoryMapSummary> GetMemoryMap(int pid, int maxRegions, TimeSpan budget, CancellationToken ct) =>
            ProbeResult<MemoryMapSummary>.Ok(new MemoryMapSummary(5400, 3100, 900, 4, 37, 2, 1, 4_194_304, false, TimeSpan.FromMilliseconds(42)));

        /// <summary>Thread sintetis: sebagian besar mulai di modul (image), dua thread mulai dari satu blok memori private (pola manual map).</summary>
        public ProbeResult<IReadOnlyList<ThreadStartInfo>> GetThreadStarts(int pid, int maxThreads)
        {
            if (pid != RobloxPid) return ProbeResult<IReadOnlyList<ThreadStartInfo>>.Fail(ProbeStatus.NotFound, "SIMULASI");
            var list = Enumerable.Range(0, 40).Select(i => new ThreadStartInfo(9000 + i, 0x7FF6_1000_0000UL + (ulong)i * 0x40, "image", 0x7FF6_1000_0000UL, 0x20)).ToList();
            list.Add(new ThreadStartInfo(9100, 0x1F2_3456_1000UL, "private", 0x1F2_3456_0000UL, 0x40));
            list.Add(new ThreadStartInfo(9101, 0x1F2_3456_2200UL, "private", 0x1F2_3456_0000UL, 0x40));
            return ProbeResult<IReadOnlyList<ThreadStartInfo>>.Ok(list);
        }
    }

    /// <summary>Jaringan sintetis yang bersih: tanpa proxy, root certificate umum, satu adapter Ethernet.</summary>
    private sealed class FakeNetworkConfig : INetworkConfigSource
    {
        public ProbeResult<IReadOnlyList<ProxySetting>> Proxies() =>
            ProbeResult<IReadOnlyList<ProxySetting>>.Ok([new ProxySetting("WinINet (pengguna)", false, null, null, null)]);

        public ProbeResult<IReadOnlyList<RootCertInfo>> RootCertificates() =>
            ProbeResult<IReadOnlyList<RootCertInfo>>.Ok([new RootCertInfo(@"LocalMachine\Root", "CN=SIMULASI Root CA", "CN=SIMULASI Root CA",
                "00SIMULASI", DateTimeOffset.Now.AddYears(-5), DateTimeOffset.Now.AddYears(5))]);

        public ProbeResult<IReadOnlyList<NetworkAdapterInfo>> Adapters() =>
            ProbeResult<IReadOnlyList<NetworkAdapterInfo>>.Ok([new NetworkAdapterInfo("Ethernet", "SIMULASI Ethernet", "Ethernet", true)]);
    }

    private sealed class FakeHistorySource : IEventSource
    {
        public string Name => "SIMULASI-history";

        public FeatureState Start(SourceContext ctx, CancellationToken ct)
        {
            var o = ctx.Mapper.Map(1, new Dictionary<string, string?>
            {
                ["UtcTime"] = DateTime.UtcNow.AddHours(-3).ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture),
                ["ProcessGuid"] = "{SIM-HIST-0001}",
                ["ProcessId"] = "5100",
                ["Image"] = @"C:\SIMULASI\tool_historis.exe",
                ["ParentImage"] = @"C:\Users\SIMULASI\AppData\Local\Roblox\Versions\version-SIMULASI0001\RobloxPlayerBeta.exe",
                ["ParentProcessId"] = "3000",
                ["Hashes"] = "SHA256=" + new string('0', 64),
            }, DateTimeOffset.Now.AddHours(-3), EventOrigin.Historical, "SIMULASI-Sysmon");
            if (o is not null) ctx.Bus.TryPublish(o);

            var cov = new Observation
            {
                EventType = EventTypes.HistoricalCoverage, Source = "SIMULASI-Sysmon", EventTime = DateTimeOffset.Now,
                Category = EventCategory.Coverage, Origin = EventOrigin.Historical,
            };
            cov.With("log", "SIMULASI").With("lookback_hours", ctx.Config.HistoricalLookbackHours.ToString(CultureInfo.InvariantCulture))
               .With("scanned", "1").With("relevant", o is null ? "0" : "1").With("truncated", "no");
            ctx.Bus.TryPublish(cov);
            return FeatureState.Active("SIMULASI: 1 event historis sintetis");
        }

        public void Dispose() { }
    }

    /// <summary>Skenario event live sintetis: injection pattern, aktivitas checker sendiri, burst duplikat, event terlambat, perubahan file dummy.</summary>
    private sealed class FakeLiveSource(string versionDir, string robloxExe, string executorDir) : IEventSource
    {
        private CancellationTokenSource? _cts;
        private Task? _task;
        public string Name => "SIMULASI-sysmon";

        public FeatureState Start(SourceContext ctx, CancellationToken ct)
        {
            _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            _task = Task.Run(() => RunAsync(ctx, _cts.Token), CancellationToken.None);
            return FeatureState.Active("SIMULASI: event Sysmon sintetis lewat mapper yang sama dengan Sysmon asli");
        }

        private async Task RunAsync(SourceContext ctx, CancellationToken ct)
        {
            try
            {
                await Task.Delay(1500, ct);
                var robloxGuid = "{SIM-ROBLOX-0001}";
                var actorGuid = "{SIM-ACTOR-0001}";
                string Utc(double secondsAgo) => DateTime.UtcNow.AddSeconds(-secondsAgo).ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture);
                void Emit(int id, Dictionary<string, string?> d)
                {
                    var o = ctx.Mapper.Map(id, d, DateTimeOffset.Now, EventOrigin.Simulation, "SIMULASI-Sysmon");
                    if (o is not null) ctx.Bus.TryPublish(o);
                }

                // 1) Akses tulis + remote thread dari proses yang sama → SUSPECTED_INJECTION.
                Emit(10, new() { ["UtcTime"] = Utc(0), ["SourceProcessGUID"] = actorGuid, ["SourceProcessId"] = "7777", ["SourceImage"] = @"C:\SIMULASI\sim_actor.exe",
                    ["TargetProcessGUID"] = robloxGuid, ["TargetProcessId"] = RobloxPid.ToString(CultureInfo.InvariantCulture), ["TargetImage"] = robloxExe,
                    ["GrantedAccess"] = "0x1F3FFF", ["CallTrace"] = "C:\\Windows\\SYSTEM32\\ntdll.dll+9d204|UNKNOWN(00007FF6)" });
                await Task.Delay(300, ct);
                Emit(8, new() { ["UtcTime"] = Utc(0), ["SourceProcessGuid"] = actorGuid, ["SourceProcessId"] = "7777", ["SourceImage"] = @"C:\SIMULASI\sim_actor.exe",
                    ["TargetProcessGuid"] = robloxGuid, ["TargetProcessId"] = RobloxPid.ToString(CultureInfo.InvariantCulture), ["TargetImage"] = robloxExe,
                    ["NewThreadId"] = "1234", ["StartAddress"] = "0x00007FF600001000", ["StartModule"] = "-", ["StartFunction"] = "-" });
                Emit(7, new() { ["UtcTime"] = Utc(0), ["ProcessGuid"] = robloxGuid, ["ProcessId"] = RobloxPid.ToString(CultureInfo.InvariantCulture), ["Image"] = robloxExe,
                    ["ImageLoaded"] = @"C:\SIMULASI\sim_module.dll", ["Signed"] = "false", ["SignatureStatus"] = "Unavailable", ["Hashes"] = "SHA256=" + new string('1', 64) });

                // 2) Aktivitas checker sendiri (handle query terbatas) → CHECKER_SELF.
                Emit(10, new() { ["UtcTime"] = Utc(0), ["SourceProcessGUID"] = "{SIM-SELF}", ["SourceProcessId"] = Environment.ProcessId.ToString(CultureInfo.InvariantCulture),
                    ["SourceImage"] = Environment.ProcessPath, ["TargetProcessGUID"] = robloxGuid, ["TargetProcessId"] = RobloxPid.ToString(CultureInfo.InvariantCulture),
                    ["TargetImage"] = robloxExe, ["GrantedAccess"] = "0x1000" });

                // 3) Burst 2000 event jaringan identik → dedup + mungkin antrean penuh (MONITORING_GAP).
                for (var i = 0; i < 2000; i++)
                    Emit(3, new() { ["UtcTime"] = Utc(0), ["ProcessGuid"] = robloxGuid, ["ProcessId"] = RobloxPid.ToString(CultureInfo.InvariantCulture), ["Image"] = robloxExe,
                        ["Protocol"] = "udp", ["Initiated"] = "true", ["DestinationIp"] = "203.0.113.10", ["DestinationPort"] = "49152" });

                // 4) Event terlambat 90 dtk → tetap dicatat dengan late_by.
                Emit(17, new() { ["UtcTime"] = Utc(90), ["ProcessGuid"] = robloxGuid, ["ProcessId"] = RobloxPid.ToString(CultureInfo.InvariantCulture),
                    ["Image"] = robloxExe, ["PipeName"] = @"\SIMULASI_pipe" });

                // 5) Perubahan file dummy: ubah berulang, rename, hapus, dan versi baru (update).
                await Task.Delay(1000, ct);
                var dll = Path.Combine(versionDir, "dummy_component.dll");
                for (var i = 0; i < 5; i++)
                {
                    await File.AppendAllTextAsync(dll, $"SIMULASI write {i}\n", ct);
                    await Task.Delay(100, ct);
                }
                await Task.Delay(3000, ct);
                var renamed = Path.Combine(versionDir, "dummy_component_renamed.dll");
                File.Move(dll, renamed);
                await Task.Delay(500, ct);
                File.Delete(renamed);
                await Task.Delay(500, ct);
                await File.WriteAllTextAsync(Path.Combine(versionDir, "ClientSettings", "ClientAppSettings.json"), "{\"SIMULASI\": false}\n", ct);

                // 6) Script baru ditulis lalu dihapus di folder executor (pola file sementara) + writefile ke workspace.
                await Task.Delay(1500, ct);
                var temp = Path.Combine(executorDir, "scripts", "sim_tmp_exec.lua");
                await File.WriteAllTextAsync(temp, "-- SIMULASI script sementara\nprint('SIMULASI jalan')\n", ct);
                await File.WriteAllTextAsync(Path.Combine(executorDir, "workspace", "sim_output.txt"), "SIMULASI output writefile\n", ct);
                await Task.Delay(1500, ct);
                File.Delete(temp);

                // 7) Beban berkelanjutan ~50 event/dtk (20 tujuan berbeda, berulang) untuk mengukur resource steady state.
                var n = 0;
                while (!ct.IsCancellationRequested)
                {
                    for (var i = 0; i < 10; i++, n++)
                        Emit(3, new() { ["UtcTime"] = Utc(0), ["ProcessGuid"] = robloxGuid, ["ProcessId"] = RobloxPid.ToString(CultureInfo.InvariantCulture), ["Image"] = robloxExe,
                            ["Protocol"] = "udp", ["Initiated"] = "true", ["DestinationIp"] = $"198.51.100.{n % 20}", ["DestinationPort"] = "49152" });
                    await Task.Delay(200, ct);
                }
            }
            catch (OperationCanceledException) { }
            catch (IOException) { }
        }

        public void Dispose()
        {
            _cts?.Cancel();
            try { _task?.Wait(TimeSpan.FromSeconds(2)); } catch (AggregateException) { }
            _cts?.Dispose();
        }
    }
}
