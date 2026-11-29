using System.Runtime.Versioning;
using System.Threading.Channels;
using System.Xml;
using Microsoft.Win32;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Session;

namespace RobloxChecker.Windows;

/// <summary>
/// Read-only: cari apakah file dari temuan REVIEW/HIGH dirujuk oleh Run/RunOnce, service/driver, atau scheduled task.
/// Tidak menonaktifkan/menghapus apa pun. Index service/task dibangun sekali, malas (saat lookup pertama).
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class PersistenceInspector : IPersistenceInspector
{
    private readonly Channel<(string Path, string EventId)> _queue =
        Channel.CreateBounded<(string, string)>(new BoundedChannelOptions(32) { FullMode = BoundedChannelFullMode.DropWrite, SingleReader = true });
    private readonly HashSet<string> _seen = new(StringComparer.OrdinalIgnoreCase);
    private List<(string Name, string ImagePath, int Type)>? _services;
    private List<(string Task, string Command)>? _tasks;
    private int _tasksDenied;
    private SourceContext? _ctx;
    private Task? _worker;
    private int _lookups;

    public FeatureState Start(SourceContext context, CancellationToken ct)
    {
        _ctx = context;
        _worker = Task.Run(() => RunAsync(ct), CancellationToken.None);
        return FeatureState.Active("Run/RunOnce, services/drivers, scheduled tasks; hanya untuk file dari temuan REVIEW/HIGH");
    }

    public void RequestLookup(string imagePath, string relatedEventId)
    {
        lock (_seen)
        {
            if (_ctx is null || _lookups >= _ctx.Config.MaxAutorunLookups || !_seen.Add(imagePath)) return;
            _lookups++;
        }
        _queue.Writer.TryWrite((imagePath, relatedEventId));
    }

    private async Task RunAsync(CancellationToken ct)
    {
        try
        {
            await foreach (var (path, eventId) in _queue.Reader.ReadAllAsync(ct).ConfigureAwait(false))
                Lookup(path, eventId);
        }
        catch (OperationCanceledException) { }
    }

    private void Lookup(string path, string eventId)
    {
        var hits = new List<(string Location, string Name, string Value)>();
        foreach (var (hive, hiveName) in new[] { (RegistryHive.CurrentUser, "HKCU"), (RegistryHive.LocalMachine, "HKLM") })
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        foreach (var sub in new[] { @"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\RunOnce" })
        {
            try
            {
                using var root = RegistryKey.OpenBaseKey(hive, view);
                using var key = root.OpenSubKey(sub, writable: false);
                if (key is null) continue;
                foreach (var name in key.GetValueNames())
                    if (key.GetValue(name) is string v && v.Contains(path, StringComparison.OrdinalIgnoreCase))
                        hits.Add(($@"{hiveName}\{sub} ({view})", name, v));
            }
            catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or IOException) { }
        }

        _services ??= LoadServices();
        foreach (var (name, image, type) in _services)
            if (image.Contains(path, StringComparison.OrdinalIgnoreCase))
                hits.Add((type is 1 or 2 ? "driver service" : "service", name, image));

        _tasks ??= LoadTasks();
        foreach (var (task, command) in _tasks)
            if (Environment.ExpandEnvironmentVariables(command).Contains(path, StringComparison.OrdinalIgnoreCase))
                hits.Add(("scheduled task", task, command));

        var ctx = _ctx!;
        if (hits.Count == 0)
        {
            var o = New(path, eventId).With("result", "tidak ada referensi di Run/RunOnce/service/driver/task yang terbaca");
            if (_tasksDenied > 0) o.With("tasks_unreadable", _tasksDenied.ToString(System.Globalization.CultureInfo.InvariantCulture));
            ctx.Bus.TryPublish(o);
            return;
        }
        foreach (var (location, name, value) in hits)
            ctx.Bus.TryPublish(New(path, eventId).With("location", location).With("name", name).With("value", value));
    }

    private static Observation New(string path, string eventId)
    {
        var o = new Observation { EventType = EventTypes.AutorunRelated, Source = "Persistence", EventTime = DateTimeOffset.Now };
        return o.With("related_event", eventId).With("file", path);
    }

    private static List<(string, string, int)> LoadServices()
    {
        var list = new List<(string, string, int)>();
        try
        {
            using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services", writable: false);
            if (services is null) return list;
            foreach (var name in services.GetSubKeyNames())
            {
                try
                {
                    using var svc = services.OpenSubKey(name, writable: false);
                    if (svc?.GetValue("ImagePath") is not string image) continue;
                    var type = svc.GetValue("Type") is int t ? t : 0;
                    list.Add((name, Environment.ExpandEnvironmentVariables(image.Replace(@"\??\", "", StringComparison.Ordinal)), type));
                }
                catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or IOException) { }
            }
        }
        catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or IOException) { }
        return list;
    }

    private List<(string, string)> LoadTasks()
    {
        var list = new List<(string, string)>();
        var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "Tasks");
        IEnumerable<string> files;
        try
        {
            files = Directory.EnumerateFiles(root, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, MaxRecursionDepth = 8 });
        }
        catch (Exception e) when (e is UnauthorizedAccessException or IOException) { return list; }

        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 1_000_000 };
        foreach (var file in files.Take(5000))
        {
            try
            {
                using var reader = XmlReader.Create(file, settings);
                while (reader.Read())
                    if (reader.NodeType == XmlNodeType.Element && reader.LocalName == "Command")
                        list.Add((file[root.Length..], reader.ReadElementContentAsString()));
            }
            catch (Exception e) when (e is UnauthorizedAccessException or IOException or XmlException)
            {
                _tasksDenied++;
            }
        }
        return list;
    }

    public void Dispose()
    {
        _queue.Writer.TryComplete();
        _worker?.Wait(TimeSpan.FromSeconds(2));
    }
}
