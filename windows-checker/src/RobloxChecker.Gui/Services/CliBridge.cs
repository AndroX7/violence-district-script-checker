using System.Reflection;
using System.Runtime.ExceptionServices;
using RobloxChecker.Core.Config;
using RobloxChecker.Core.Session;

namespace RobloxChecker.Gui.Services;

/// <summary>
/// Jembatan ke kode CLI yang di-link (src/RobloxChecker/Program.cs). Method yang dibutuhkan bersifat private di sana dan
/// sengaja tidak diubah, jadi dipanggil lewat refleksi. Dengan begitu GUI memakai platform Windows, parsing argumen,
/// dan versi yang identik dengan RobloxChecker.exe.
/// </summary>
internal static class CliBridge
{
    private const BindingFlags Private = BindingFlags.NonPublic | BindingFlags.Static;

    public static string Version { get; } =
        typeof(Program).GetField("Version", Private)?.GetRawConstantValue() as string ?? "0.0.0";

    public static string BuildStatus => Program.BuildStatus;

    /// <summary>Program.Main apa adanya; return exit code CLI.</summary>
    public static int RunCli(string[] args)
    {
        var main = Method("Main");
        var task = (Task<int>)Invoke(main, [args])!;
        return task.GetAwaiter().GetResult();
    }

    /// <summary>Program.BuildWindowsPlatform: platform yang sama dengan mode CLI (tanpa folder validasi).</summary>
    public static PlatformServices BuildWindowsPlatform(CheckerConfig config, CheckerMode mode) =>
        (PlatformServices)Invoke(Method("BuildWindowsPlatform"), [config, mode, new List<string>()])!;

    private static MethodInfo Method(string name) =>
        typeof(Program).GetMethod(name, Private)
        ?? throw new MissingMethodException(typeof(Program).FullName, name);

    private static object? Invoke(MethodInfo method, object?[] args)
    {
        try { return method.Invoke(null, args); }
        catch (TargetInvocationException e) when (e.InnerException is not null)
        {
            ExceptionDispatchInfo.Capture(e.InnerException).Throw();
            throw;
        }
    }
}
