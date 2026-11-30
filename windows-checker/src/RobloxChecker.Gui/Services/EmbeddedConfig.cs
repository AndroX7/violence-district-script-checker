namespace RobloxChecker.Gui.Services;

/// <summary>
/// checker.config.json dan indicators.json ikut di dalam exe supaya exe bisa dibawa sendirian.
///
/// GUI (mode turnamen) SELALU memakai salinan bawaan: pemain mengendalikan PC-nya, jadi file config di samping exe
/// tidak boleh bisa mematikan pemeriksaan (mis. ExecutorSignals=false). Salinan diekstrak ke folder Temp unik per
/// proses, ditulis ulang setiap kali, sehingga file yang ditanam sebelumnya tidak terbaca.
///
/// Mode CLI tetap mengikuti perilaku RobloxChecker.exe (file di samping exe / --config diutamakan).
/// </summary>
internal static class EmbeddedConfig
{
    public const string ConfigName = "checker.config.json";
    public const string IndicatorsName = "indicators.json";

    private static readonly Lazy<string> RunDir = new(() =>
    {
        var dir = Path.Combine(Path.GetTempPath(), "VDIDChecker", $"{Environment.ProcessId}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    });

    /// <summary>Path config bawaan untuk GUI, atau null bila gagal diekstrak (Load() lalu memakai default + peringatan).</summary>
    public static string? GuiConfigPath() => Extract(ConfigName);

    public static string? GuiIndicatorsPath() => Extract(IndicatorsName);

    /// <summary>True kalau ada file config di samping exe yang sengaja diabaikan GUI.</summary>
    public static bool HasIgnoredOverrides() =>
        File.Exists(Path.Combine(AppContext.BaseDirectory, ConfigName)) ||
        File.Exists(Path.Combine(AppContext.BaseDirectory, IndicatorsName));

    /// <summary>Mode CLI: tambahkan --config/--indicators bawaan hanya bila pengguna tidak memberi dan file di samping exe tidak ada.</summary>
    public static string[] WithDefaultConfigArgs(string[] args)
    {
        var list = new List<string>(args);
        AddIfMissing(list, "--config", ConfigName);
        AddIfMissing(list, "--indicators", IndicatorsName);
        return list.ToArray();
    }

    /// <summary>Hapus folder ekstraksi saat aplikasi ditutup (best effort).</summary>
    public static void Cleanup()
    {
        if (!RunDir.IsValueCreated) return;
        try { Directory.Delete(RunDir.Value, recursive: true); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    private static void AddIfMissing(List<string> args, string option, string name)
    {
        if (args.Any(a => string.Equals(a, option, StringComparison.OrdinalIgnoreCase))) return;
        if (args.Any(a => string.Equals(a, "--help", StringComparison.OrdinalIgnoreCase) || a is "-h" or "/?" || string.Equals(a, "--version", StringComparison.OrdinalIgnoreCase))) return;
        if (File.Exists(Path.Combine(AppContext.BaseDirectory, name))) return;
        var path = Extract(name);
        if (path is null) return;
        args.Add(option);
        args.Add(path);
    }

    private static string? Extract(string name)
    {
        try
        {
            using var stream = typeof(EmbeddedConfig).Assembly.GetManifestResourceStream(name);
            if (stream is null) return null;
            var path = Path.Combine(RunDir.Value, name);
            using (var file = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.Read))
                stream.CopyTo(file);
            return path;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}
