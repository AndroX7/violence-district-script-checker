using Avalonia;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.Threading;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Session;
using RobloxChecker.Gui.Services;
using RobloxChecker.Gui.Tests;
using RobloxChecker.Gui.ViewModels;
using RobloxChecker.Gui.Views;
using Xunit;

[assembly: AvaloniaTestApplication(typeof(TestAppBuilder))]
[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace RobloxChecker.Gui.Tests;

public static class TestAppBuilder
{
    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>()
            .UseSkia()
            .WithInterFont()
            .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false });
}

/// <summary>
/// Scan simulasi sungguhan lewat GUI (pipeline Core asli, data sintetis) + render setiap layar ke PNG
/// (TestResults/screens) untuk dicek visual terhadap desain di asset/.
/// </summary>
public class UiTests
{
    private static readonly string ScreenDir = Path.Combine(AppContext.BaseDirectory, "screens");

    [AvaloniaFact]
    public async Task SimulatedScanEndToEndAndScreens()
    {
        var output = Directory.CreateTempSubdirectory("vdid-gui-test").FullName;
        ScanRunner.OutputDirectoryOverride = output;
        MainViewModel.FullDuration = TimeSpan.FromSeconds(12);
        Directory.CreateDirectory(ScreenDir);
        try
        {
            var window = new MainWindow();
            window.Show();
            var vm = (MainViewModel)window.DataContext!;
            await Pump(TimeSpan.FromMilliseconds(600));
            Assert.True(vm.IsStart);
            Assert.False(vm.StartCommand.CanExecute(null)); // consent wajib
            Assert.Equal(ScanKind.Full, vm.Kind);            // default: Full
            Assert.Equal(3, vm.Modes.Count);

            vm.Consent = true;
            Assert.False(vm.StartCommand.CanExecute(null)); // nama peserta juga wajib
            vm.Participant = "   ";
            Assert.False(vm.StartCommand.CanExecute(null));
            vm.Participant = "TesterVDID";
            Assert.True(vm.StartCommand.CanExecute(null));
            await Pump(TimeSpan.FromMilliseconds(300));
            Capture(window, "01-start.png");

            vm.StartCommand.Execute(null);
            await Pump(TimeSpan.FromSeconds(7));
            Assert.True(vm.IsScanning);
            Assert.NotEmpty(vm.Log);
            Capture(window, "02-scanning.png");

            var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(60);
            while (!vm.IsResult && DateTime.UtcNow < deadline) await Pump(TimeSpan.FromMilliseconds(250));
            Assert.True(vm.IsResult, "scan did not finish");
            await Pump(TimeSpan.FromMilliseconds(500));
            Capture(window, "03-result-simulation.png");

            var result = vm.Result!;
            Assert.True(result.Simulation);
            Assert.NotEqual(Verdict.Clean, result.Verdict); // skenario simulasi memuat indikasi
            Assert.Single(Directory.GetFiles(output, "Roblox_Check_Report_SIMULASI_*.txt"));

            vm.ShowResult(SolaraResult());
            await Pump(TimeSpan.FromMilliseconds(500));
            Capture(window, "04-result-suspect.png");

            vm.ShowResult(CleanResult());
            await Pump(TimeSpan.FromMilliseconds(500));
            Capture(window, "05-result-clean.png");

            vm.ShowResult(ReviewResult());
            await Pump(TimeSpan.FromMilliseconds(500));
            Capture(window, "06-result-review.png");

            vm.ShowResult(SolaraResult());
            vm.Result!.ConsoleExpanded = true;
            await Pump(TimeSpan.FromMilliseconds(500));
            Capture(window, "07-result-suspect-console.png");
            window.Close();
        }
        finally
        {
            ScanRunner.OutputDirectoryOverride = null;
            MainViewModel.FullDuration = TimeSpan.FromMinutes(3);
            try { Directory.Delete(output, recursive: true); } catch (IOException) { }
        }
    }

    [AvaloniaFact]
    public async Task LiveMonitoringRunsUntilConfirmedStop()
    {
        var output = Directory.CreateTempSubdirectory("vdid-gui-live").FullName;
        ScanRunner.OutputDirectoryOverride = output;
        Directory.CreateDirectory(ScreenDir);
        try
        {
            var window = new MainWindow();
            window.Show();
            var vm = (MainViewModel)window.DataContext!;
            await Pump(TimeSpan.FromMilliseconds(400));

            vm.Modes.Single(m => m.Kind == ScanKind.Live).SelectCommand.Execute(null);
            Assert.Equal(ScanKind.Live, vm.Kind);
            Assert.True(vm.Modes.Single(m => m.Kind == ScanKind.Live).IsSelected);
            Assert.False(vm.Modes.Single(m => m.Kind == ScanKind.Full).IsSelected);
            vm.Consent = true;
            vm.Participant = "TesterVDID";
            await Pump(TimeSpan.FromMilliseconds(300));
            Capture(window, "08-start-live-selected.png");

            vm.StartCommand.Execute(null);
            await Pump(TimeSpan.FromSeconds(6));
            Assert.True(vm.IsScanning);
            Assert.True(vm.IsLiveScan);
            Assert.True(vm.RingSpinning);
            Assert.Contains(":", vm.CenterMain, StringComparison.Ordinal); // waktu berjalan, bukan persen
            Assert.True(vm.HasLatestHigh);                                  // skenario simulasi memuat HIGH
            Capture(window, "09-live-scanning.png");

            // Stop selalu lewat konfirmasi; batal = tetap jalan.
            vm.StopCommand.Execute(null);
            await Pump(TimeSpan.FromMilliseconds(300));
            Assert.True(vm.IsStopConfirmOpen);
            Capture(window, "10-stop-confirm.png");
            vm.CancelStopCommand.Execute(null);
            await Pump(TimeSpan.FromSeconds(2));
            Assert.False(vm.IsStopConfirmOpen);
            Assert.True(vm.IsScanning);

            // Menutup jendela saat scan juga minta konfirmasi.
            Assert.False(vm.RequestClose());
            Assert.True(vm.IsStopConfirmOpen);
            Assert.Equal("Close and stop the scan?", vm.StopConfirmTitle);
            vm.CancelStopCommand.Execute(null);
            Assert.Equal("Stop live monitoring?", vm.StopConfirmTitle);

            vm.StopCommand.Execute(null);
            vm.ConfirmStopCommand.Execute(null);
            var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(60);
            while (!vm.IsResult && DateTime.UtcNow < deadline) await Pump(TimeSpan.FromMilliseconds(250));
            Assert.True(vm.IsResult, "live session did not stop");
            Assert.Equal(ScanKind.Live, vm.Result!.Kind);
            Assert.StartsWith("Live", vm.Result.Mode, StringComparison.Ordinal);
            Assert.StartsWith("USER_STOP", vm.Result.StopReason, StringComparison.Ordinal);
            Assert.False(vm.Result.StoppedEarly); // Live memang berhenti lewat Stop
            await Pump(TimeSpan.FromMilliseconds(400));
            Capture(window, "11-live-result.png");
            window.Close();
        }
        finally
        {
            ScanRunner.OutputDirectoryOverride = null;
            try { Directory.Delete(output, recursive: true); } catch (IOException) { }
        }
    }

    [AvaloniaFact]
    public async Task QuickScanUsesQuickDurationAndFlagsLimitedCoverage()
    {
        var output = Directory.CreateTempSubdirectory("vdid-gui-quick").FullName;
        ScanRunner.OutputDirectoryOverride = output;
        MainViewModel.QuickDuration = TimeSpan.FromSeconds(10);
        try
        {
            var window = new MainWindow();
            window.Show();
            var vm = (MainViewModel)window.DataContext!;
            vm.Modes.Single(m => m.Kind == ScanKind.Quick).SelectCommand.Execute(null);
            vm.Consent = true;
            vm.Participant = "TesterVDID";
            vm.StartCommand.Execute(null);
            var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(60);
            while (!vm.IsResult && DateTime.UtcNow < deadline) await Pump(TimeSpan.FromMilliseconds(250));
            Assert.True(vm.IsResult);
            Assert.True(vm.Result!.IsQuickScan);
            Assert.StartsWith("DURATION_ELAPSED", vm.Result.StopReason, StringComparison.Ordinal);
            Assert.False(vm.Result.StoppedEarly);
            await Pump(TimeSpan.FromMilliseconds(400));
            Capture(window, "12-quick-result.png");
            window.Close();
        }
        finally
        {
            ScanRunner.OutputDirectoryOverride = null;
            MainViewModel.QuickDuration = TimeSpan.FromMinutes(1);
            try { Directory.Delete(output, recursive: true); } catch (IOException) { }
        }
    }

    private static async Task Pump(TimeSpan duration)
    {
        var end = DateTime.UtcNow + duration;
        do
        {
            Dispatcher.UIThread.RunJobs();
            AvaloniaHeadlessPlatform.ForceRenderTimerTick();
            await Task.Delay(40);
        } while (DateTime.UtcNow < end);
    }

    private static void Capture(MainWindow window, string name)
    {
        Dispatcher.UIThread.RunJobs();
        AvaloniaHeadlessPlatform.ForceRenderTimerTick();
        var frame = window.CaptureRenderedFrame();
        Assert.NotNull(frame);
        frame!.Save(Path.Combine(ScreenDir, name));
    }

    private static ScanResult Build(params ReportEvent[] events) =>
        ResultBuilder.Build(events, null, "Enhanced", @"C:\Users\player\Desktop\Roblox_Check_Report_20261130_201441.txt", simulation: false);

    internal static ScanResult SolaraResult()
    {
        const string root = @"%USERPROFILE%\AppData\Local\Solara";
        const string exe = root + @"\Solara.exe";
        const string actor = "actor=pid=9132,start=2026-11-30T20:09:12.000+07:00";
        return Build(
            Fixture.Line("HIGH", EventTypes.ExecutorBehaviorSuspected, "ExecutorCorrelator",
                $"{actor}; actor_image={exe}; level=high; signals=A:koneksi localhost ke Roblox + B:pola folder executor + D:akses tulis/thread ke Roblox + U:overlay di atas Roblox + C:unsigned/ter-pack; ipc_event=E000012"),
            Fixture.Line("HIGH", EventTypes.SuspectedInjection, "Correlator", $"{actor}; actor_image={exe}; rule=REMOTE_THREAD + PROCESS_ACCESS(tulis); window_s=120"),
            Fixture.Line("REVIEW", EventTypes.OverlayOverRoblox, "ExecutorSignals", $"{actor}; actor_image={exe}; actor_name=Solara.exe; flags=TOPMOST, LAYERED, TRANSPARENT"),
            Fixture.Line("REVIEW", EventTypes.ProcessHandleToRoblox, "ExecutorSignals", $"{actor}; actor_image={exe}; actor_name=Solara.exe; granted_access=0x1F3FFF; rights=VM_WRITE|VM_OPERATION|CREATE_THREAD"),
            Fixture.Line("REVIEW", EventTypes.LocalIpcToRoblox, "ExecutorSignals", $"{actor}; actor_image={exe}; actor_name=Solara.exe; service_port=24892"),
            Fixture.Line("REVIEW", EventTypes.ExecutorFolderPattern, "ExecutorSignals", $"{actor}; actor_image={exe}; executor_root={root}; markers=autoexec, workspace, bin"),
            Fixture.Line("REVIEW", EventTypes.UnsignedUserProcess, "ExecutorSignals", $"{actor}; actor_image={exe}; name=Solara.exe; signature=NotSigned; started=2026-11-30T20:09:12.000+07:00"),
            Fixture.Line("INFO", EventTypes.ExecutableProvenance, "ExecutorSignals",
                $"{actor}; actor_image={exe}; name=Solara.exe; exists=yes; signature=NotSigned; packer=UPX; created=2026-11-30T19:48:02.000+07:00; motw_zone=3 (internet); downloaded_from=https://getsolara.dev/download; suspicious=yes"),
            Fixture.Line("REVIEW", EventTypes.ExecutorScriptCaptured, "ExecutorScripts",
                $"executor_root={root}; relative=workspace\\vd_hub.lua; path={root}\\workspace\\vd_hub.lua; sha256=7F3AAB12CD34EF56AB12CD34EF56AB12CD34EF56AB12CD34EF56AB12CD34C91E; preview=loadstring(game:HttpGet(\"https://raw.githubusercontent.com/xxxxxxx/vd-hub/main/loader.lua\"))()"),
            Fixture.Line("REVIEW", EventTypes.HistoricalExecution, "ExecutionHistory",
                @"path=%USERPROFILE%\AppData\Local\Xeno\Xeno.exe; last_run=2026-11-12T21:04:00.000+07:00; sources=UserAssist; level=review; executor_root=%USERPROFILE%\AppData\Local\Xeno; markers=autoexec, workspace"),
            Fixture.Line("INFO", EventTypes.ProcessIdentityInfo, "HashWorker", @"path=C:\Program Files\Roblox\RobloxPlayerBeta.exe; sha256=00; signature=Valid (Roblox Corporation)").AsEnrichment());
    }

    internal static ScanResult CleanResult() =>
        ResultBuilder.Build(
            [
                Fixture.Line("INFO", EventTypes.FeatureStatus, "Session", "feature=executor_signals; status=active"),
                Fixture.Line("INFO", EventTypes.FeatureStatus, "Session", "feature=executor_folder_scan; status=active"),
                Fixture.Line("INFO", EventTypes.FeatureStatus, "Session", "feature=file_monitor; status=active"),
                Fixture.Line("INFO", EventTypes.FeatureStatus, "Session", "feature=overlay_check; status=active"),
                Fixture.Line("INFO", EventTypes.FeatureStatus, "Session", "feature=driver_check; status=active"),
                Fixture.Line("INFO", EventTypes.FeatureStatus, "Session", "feature=execution_history; status=active"),
            ],
            new SessionResult(Conclusion.NoIndicatorsInScope, "DURATION_ELAPSED", @"C:\Users\player\Desktop\Roblox_Check_Report_20261130_210012.txt", true),
            "Enhanced", @"C:\Users\player\Desktop\Roblox_Check_Report_20261130_210012.txt", false);

    internal static ScanResult ReviewResult() =>
        ResultBuilder.Build(
            [
                Fixture.Line("REVIEW", EventTypes.FileChanged, "FileWatcher", @"path=%LOCALAPPDATA%\Roblox\Versions\version-4f2a91c7\ClientSettings\ClientAppSettings.json; watch_kind=version_dir"),
                Fixture.Line("REVIEW", EventTypes.OverlayOverRoblox, "ExecutorSignals",
                    @"actor=pid=900,start=unknown; actor_image=%LOCALAPPDATA%\Programs\CrosshairX\CrosshairX.exe; actor_name=CrosshairX.exe"),
            ],
            new SessionResult(Conclusion.IndicationsToReview, "DURATION_ELAPSED", "r.txt", true),
            "Enhanced", @"C:\Users\player\Desktop\Roblox_Check_Report_20261130_213855.txt", false);
}

internal static class ReportEventExtensions
{
    public static ReportEvent AsEnrichment(this ReportEvent e) => new()
    {
        Timestamp = e.Timestamp,
        EventId = e.EventId,
        Severity = e.Severity,
        EventType = e.EventType,
        IsEnrichment = true,
        Source = e.Source,
        Origin = e.Origin,
        Evidence = e.Evidence,
        Interpretation = e.Interpretation,
    };
}
