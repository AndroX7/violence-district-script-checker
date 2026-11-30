using System.Runtime.InteropServices;
using Avalonia;
using RobloxChecker.Gui.Services;

namespace RobloxChecker.Gui;

/// <summary>
/// Satu exe untuk dua mode:
///   tanpa argumen  → GUI
///   dengan argumen → CLI RobloxChecker yang sama persis (Program.Main), output ke console pemanggil.
/// Exe bertipe GUI (WinExe), jadi untuk mode CLI console pemanggil ditempelkan dengan AttachConsole.
/// </summary>
internal static class EntryPoint
{
    [STAThread]
    public static int Main(string[] args)
    {
        if (args.Length > 0) return RunCli(args);
        BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
        return 0;
    }

    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .WithInterFont()
            .LogToTrace();

    private static int RunCli(string[] args)
    {
        if (OperatingSystem.IsWindows() && !AttachConsole(AttachParentProcess)) AllocConsole();
        return CliBridge.RunCli(EmbeddedConfig.WithDefaultConfigArgs(args));
    }

    private const int AttachParentProcess = -1;

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AttachConsole(int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AllocConsole();
}
