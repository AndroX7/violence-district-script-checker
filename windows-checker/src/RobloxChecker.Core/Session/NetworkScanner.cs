using System.Diagnostics;
using System.Globalization;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Pipeline;

namespace RobloxChecker.Core.Session;

/// <summary>
/// Konfigurasi jaringan yang bisa dipakai untuk menyadap, menahan, atau mengubah lalu lintas ke Roblox:
///   - SYSTEM_PROXY_CONFIGURED   proxy WinINet/WinHTTP. Proxy di localhost = alat penyadap lokal (Fiddler, Charles, mitmproxy).
///                               Alamat proxy non-lokal tidak dicatat (privasi; umum di jaringan kantor/sekolah).
///   - INTERCEPTION_ROOT_CERT    root certificate alat penyadap HTTPS (dicocokkan dari nama penerbit), atau root baru
///                               buatan sendiri di store pengguna (konteks).
///   - NETWORK_TRAFFIC_TOOL      driver pengatur/pengubah paket (WinDivert dipakai clumsy & lag switch, NetLimiter),
///                               saat checker mulai atau dimuat selama sesi.
///   - VPN_ADAPTER_PRESENT       adapter VPN/tunnel aktif (konteks; VPN sah sangat umum).
/// Semua read-only. Isi lalu lintas tidak dibaca.
/// </summary>
public sealed class NetworkScanner
{
    private const string Source = "Network";
    private static readonly TimeSpan RecentRoot = TimeSpan.FromDays(30);

    /// <summary>Nama penerbit root certificate alat penyadap HTTPS yang umum. Dicocokkan tanpa membedakan huruf besar/kecil.</summary>
    public static readonly string[] InterceptionCertMarkers =
        ["DO_NOT_TRUST", "Fiddler", "mitmproxy", "Charles Proxy", "PortSwigger", "Burp Suite", "HTTP Toolkit", "Proxyman"];

    /// <summary>Driver pengatur paket: awalan nama service (WinDivert membuat service "WinDivert" / "WinDivert14").</summary>
    private static readonly (string Prefix, string Tool)[] TrafficDriverNames = [("WinDivert", "WinDivert"), ("nldrv", "NetLimiter")];
    /// <summary>Penanda di ProductName/FileDescription file driver (tetap kena walau nama service diganti).</summary>
    private static readonly string[] TrafficProductMarkers = ["WinDivert", "NetLimiter", "NetBalancer"];

    private static readonly string[] VpnMarkers =
        ["TAP-Windows", "TAP-", "Wintun", "WireGuard", "OpenVPN", "ZeroTier", "Tailscale", "Radmin VPN", "Hamachi", "NordLynx",
         "ProtonVPN", "Mullvad", "WARP", "SoftEther", "Fortinet", "Cisco AnyConnect", "GlobalProtect"];
    private static readonly string[] BuiltInTunnels = ["Teredo", "isatap", "6to4", "IP-HTTPS", "Loopback", "Kernel Debug"];

    private readonly EventBus _bus;
    private readonly INetworkConfigSource? _config;
    private readonly IDriverSource? _drivers;
    private readonly IConnectionSource? _connections;
    private readonly IProcessInspector? _inspector;
    private readonly Func<bool> _robloxRunning;
    private readonly Func<string, string?> _productOf;
    private readonly HashSet<string> _proxyReported = new(StringComparer.Ordinal);
    private readonly HashSet<string> _certReported = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _toolReported = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Hasil per (nama driver, path): info versi file dibaca sekali saja, bukan tiap rekonsiliasi.</summary>
    private readonly Dictionary<string, TrafficToolMatch?> _driverVerdicts = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _unavailable = new(StringComparer.Ordinal);
    private bool _vpnReported;
    private bool _driverBaselineDone;
    private int _calls;

    public NetworkScanner(EventBus bus, INetworkConfigSource? config, IDriverSource? drivers, Func<bool> robloxRunning,
        IConnectionSource? connections = null, IProcessInspector? inspector = null, Func<string, string?>? productOf = null)
    {
        _bus = bus;
        _config = config;
        _drivers = drivers;
        _robloxRunning = robloxRunning;
        _connections = connections;
        _inspector = inspector;
        _productOf = productOf ?? ReadProduct;
    }

    public int ProxyFindings { get; private set; }
    public int CertFindings { get; private set; }
    public int TrafficTools { get; private set; }
    public int VpnAdapters { get; private set; }

    /// <summary>Panggilan pertama = inventaris lengkap. Berikutnya: proxy & driver tiap panggilan, sertifikat tiap 6 panggilan.</summary>
    public void Scan(DateTimeOffset now)
    {
        var first = _calls++ == 0;
        ScanProxies(now);
        ScanTrafficDrivers(now);
        if (first || _calls % 6 == 0) ScanCertificates(now);
        if (first) ScanAdapters(now);
    }

    // ---------------- Proxy ----------------

    public void ScanProxies(DateTimeOffset now)
    {
        if (_config is null) return;
        var r = _config.Proxies();
        if (r.Status != ProbeStatus.Ok || r.Value is null) { Unavailable(now, "system_proxy", r); return; }
        foreach (var p in r.Value)
        {
            if (ProxyObservation(now, p) is not { } o) continue;
            var key = $"{p.Scope}|{o.Get("endpoints")}|{o.Get("pac")}";
            if (!_proxyReported.Add(key)) continue;
            ProxyFindings++;
            if (o.Get("local") == "yes") AddListener(o);
            Publish(o.With("roblox_running", _robloxRunning() ? "yes" : "no"));
        }
    }

    /// <summary>Null kalau proxy tidak aktif. Alamat non-lokal tidak ditulis (hanya keberadaannya).</summary>
    public static Observation? ProxyObservation(DateTimeOffset now, ProxySetting p)
    {
        var endpoints = p.Enabled ? ParseProxyServer(p.Server) : [];
        var pacHost = HostOf(p.AutoConfigUrl);
        if (endpoints.Count == 0 && pacHost is null) return null;

        var local = endpoints.Where(e => IsLocalHost(e.Host)).ToList();
        var pacLocal = pacHost is not null && IsLocalHost(pacHost);
        var o = new Observation { EventType = EventTypes.SystemProxyConfigured, Source = Source, EventTime = now };
        o.With("scope", p.Scope)
         .With("local", local.Count > 0 || pacLocal ? "yes" : "no")
         .With("endpoints", endpoints.Count == 0 ? null
             : string.Join(", ", endpoints.Select(e => IsLocalHost(e.Host) ? $"{e.Scheme}{e.Host}:{e.Port}" : $"{e.Scheme}non-lokal (alamat tidak dicatat)")))
         .With("local_ports", local.Count > 0 ? string.Join(", ", local.Select(e => e.Port).Distinct()) : null)
         .With("pac", pacHost is null ? null : pacLocal ? p.AutoConfigUrl : "PAC non-lokal (alamat tidak dicatat)")
         .With("note", local.Count > 0 || pacLocal
             ? "lalu lintas aplikasi yang memakai proxy sistem dilewatkan ke program di PC ini (pola Fiddler/Charles/mitmproxy)"
             : "proxy non-lokal umum di jaringan kantor/sekolah; alamat tidak dicatat");
        return o;
    }

    public sealed record ProxyEndpoint(string Scheme, string Host, int Port);

    /// <summary>"host:port", "http=host:port;https=host:port", "socks=host:port", dengan atau tanpa skema URL.</summary>
    public static List<ProxyEndpoint> ParseProxyServer(string? server)
    {
        var list = new List<ProxyEndpoint>();
        if (string.IsNullOrWhiteSpace(server)) return list;
        foreach (var raw in server.Split([';', ' '], StringSplitOptions.RemoveEmptyEntries))
        {
            var part = raw.Trim();
            var scheme = "";
            var eq = part.IndexOf('=');
            if (eq > 0) { scheme = part[..eq].ToLowerInvariant() + "="; part = part[(eq + 1)..]; }
            var sep = part.IndexOf("://", StringComparison.Ordinal);
            if (sep >= 0) part = part[(sep + 3)..];
            part = part.TrimEnd('/');
            string host;
            var port = 80;
            if (part.StartsWith('['))
            {
                var close = part.IndexOf(']');
                if (close < 0) continue;
                host = part[1..close];
                if (close + 2 <= part.Length - 1 && part[close + 1] == ':') int.TryParse(part[(close + 2)..], NumberStyles.None, CultureInfo.InvariantCulture, out port);
            }
            else
            {
                var colon = part.LastIndexOf(':');
                host = colon > 0 ? part[..colon] : part;
                if (colon > 0 && !int.TryParse(part[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out port)) port = 80;
            }
            if (host.Length > 0) list.Add(new ProxyEndpoint(scheme, host, port));
        }
        return list;
    }

    private static string? HostOf(string? url)
    {
        if (string.IsNullOrWhiteSpace(url)) return null;
        return Uri.TryCreate(url.Trim(), UriKind.Absolute, out var u) ? u.Host.Trim('[', ']') : url.Trim();
    }

    public static bool IsLocalHost(string host) =>
        host.Equals("localhost", StringComparison.OrdinalIgnoreCase) || host == "::1" || host.StartsWith("127.", StringComparison.Ordinal) ||
        host == "0.0.0.0";

    /// <summary>Program yang LISTEN di port proxy lokal (tabel TCP, tanpa admin).</summary>
    private void AddListener(Observation o)
    {
        if (_connections is null || o.Get("local_ports") is not { } portsText) return;
        var ports = portsText.Split(", ").Select(s => int.TryParse(s, CultureInfo.InvariantCulture, out var v) ? v : -1).ToHashSet();
        var r = _connections.SnapshotTcp();
        if (r.Status != ProbeStatus.Ok || r.Value is null) return;
        var listener = r.Value.FirstOrDefault(c => c.State == "LISTEN" && ports.Contains(c.LocalPort) &&
                                                   (TcpConnection.IsLoopbackAddress(c.LocalAddress) || c.LocalAddress is "0.0.0.0" or "::"));
        if (listener is null)
        {
            o.With("listener", "tidak ada program yang mendengarkan di port ini saat dicek (proxy sisa/tidak aktif)");
            return;
        }
        var image = _inspector?.GetDetails(listener.OwnerPid).Value?.ImagePath;
        o.With("listener_pid", listener.OwnerPid.ToString(CultureInfo.InvariantCulture)).With("listener_image", image);
    }

    // ---------------- Root certificate ----------------

    public void ScanCertificates(DateTimeOffset now)
    {
        if (_config is null) return;
        var r = _config.RootCertificates();
        if (r.Status != ProbeStatus.Ok || r.Value is null) { Unavailable(now, "root_certificates", r); return; }
        foreach (var o in CertObservations(now, r.Value))
        {
            if (!_certReported.Add(o.Get("thumbprint")!)) continue;
            CertFindings++;
            Publish(o);
        }
    }

    /// <summary>
    /// kind=interception_tool: subject/issuer cocok penanda alat penyadap (REVIEW).
    /// kind=recent_user_root: root buatan sendiri (subject = issuer) di CurrentUser\Root, dibuat ≤ 30 hari, tidak ada di LocalMachine (INFO).
    /// </summary>
    public static List<Observation> CertObservations(DateTimeOffset now, IReadOnlyList<RootCertInfo> certs)
    {
        var list = new List<Observation>();
        var machine = certs.Where(c => c.Store.StartsWith("LocalMachine", StringComparison.OrdinalIgnoreCase))
            .Select(c => c.Thumbprint).ToHashSet(StringComparer.OrdinalIgnoreCase);
        // Store CurrentUser\Root di Windows ikut menampilkan root mesin: satu sertifikat = satu temuan, semua store dicantumkan.
        foreach (var same in certs.GroupBy(c => c.Thumbprint, StringComparer.OrdinalIgnoreCase))
        {
            var c = same.First();
            var stores = string.Join(", ", same.Select(x => x.Store).Distinct(StringComparer.OrdinalIgnoreCase));
            var marker = InterceptionCertMarkers.FirstOrDefault(m =>
                c.Subject.Contains(m, StringComparison.OrdinalIgnoreCase) || c.Issuer.Contains(m, StringComparison.OrdinalIgnoreCase));
            string kind;
            if (marker is not null) kind = "interception_tool";
            else if (same.Any(x => x.Store.StartsWith("CurrentUser", StringComparison.OrdinalIgnoreCase)) && !machine.Contains(c.Thumbprint) &&
                     string.Equals(c.Subject, c.Issuer, StringComparison.OrdinalIgnoreCase) && c.NotBefore is { } nb && now - nb <= RecentRoot && nb <= now.AddDays(1))
                kind = "recent_user_root";
            else continue;

            var o = new Observation { EventType = EventTypes.InterceptionRootCert, Source = Source, EventTime = now };
            o.With("kind", kind).With("store", stores).With("subject", c.Subject).With("issuer", c.Issuer == c.Subject ? null : c.Issuer)
             .With("thumbprint", c.Thumbprint).With("marker", marker)
             .With("not_before", c.NotBefore is { } b ? Time.Iso(b) : null).With("not_after", c.NotAfter is { } a ? Time.Iso(a) : null)
             .With("note", kind == "interception_tool"
                 ? "root certificate alat penyadap HTTPS: lalu lintas HTTPS aplikasi yang memercayai store Windows bisa dibaca/diubah di PC ini"
                 : "root certificate buatan sendiri yang baru ditambahkan pengguna; alat dev (mkcert, IIS Express) juga membuatnya");
            list.Add(o);
        }
        return list;
    }

    // ---------------- Driver pengatur lalu lintas ----------------

    public void ScanTrafficDrivers(DateTimeOffset now)
    {
        if (_drivers is null) return;
        var r = _drivers.ActiveDrivers();
        if (r.Status != ProbeStatus.Ok || r.Value is null) return;   // kegagalan sudah dicatat oleh EnvironmentScanner (drivers)
        var baseline = !_driverBaselineDone;
        _driverBaselineDone = true;
        foreach (var d in r.Value)
        {
            var cacheKey = d.Name + "|" + d.ImagePath;
            if (!_driverVerdicts.TryGetValue(cacheKey, out var tool))
            {
                tool = TrafficToolOf(d, d.ImagePath is { } p && File.Exists(p) ? _productOf(p) : null);
                if (_driverVerdicts.Count < 4096) _driverVerdicts[cacheKey] = tool;
            }
            if (tool is null) continue;
            if (!_toolReported.Add(d.Name)) continue;
            TrafficTools++;
            var o = new Observation { EventType = EventTypes.NetworkTrafficTool, Source = Source, EventTime = now, HashPath = d.ImagePath, HashPurpose = HashPurpose.Indicator };
            o.With("tool", tool.Tool).With("driver", d.Name).With("path", d.ImagePath).With("matched_by", tool.MatchedBy)
             .With("when", baseline ? "sudah aktif saat checker mulai" : "dimuat selama sesi")
             .With("roblox_running", _robloxRunning() ? "yes" : "no")
             .With("note", "driver ini bisa menahan, menunda, atau membuang paket per aplikasi (lag switch). Isi lalu lintas tidak dibaca");
            Publish(o);
        }
    }

    public sealed record TrafficToolMatch(string Tool, string MatchedBy);

    public static TrafficToolMatch? TrafficToolOf(DriverInfo d, string? product)
    {
        foreach (var (prefix, tool) in TrafficDriverNames)
            if (d.Name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return new TrafficToolMatch(tool, "nama service driver");
        if (product is not null)
            foreach (var m in TrafficProductMarkers)
                if (product.Contains(m, StringComparison.OrdinalIgnoreCase)) return new TrafficToolMatch(m, "ProductName/FileDescription file driver");
        return null;
    }

    private static string? ReadProduct(string path)
    {
        try
        {
            var v = FileVersionInfo.GetVersionInfo(path);
            var s = $"{v.ProductName} {v.FileDescription}".Trim();
            return s.Length == 0 ? null : s;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or FileNotFoundException) { return null; }
    }

    // ---------------- Adapter VPN ----------------

    public void ScanAdapters(DateTimeOffset now)
    {
        if (_config is null || _vpnReported) return;
        var r = _config.Adapters();
        if (r.Status != ProbeStatus.Ok || r.Value is null) { Unavailable(now, "network_adapters", r); return; }
        _vpnReported = true;
        if (VpnObservation(now, r.Value) is not { } o) return;
        VpnAdapters = int.Parse(o.Get("count")!, CultureInfo.InvariantCulture);
        Publish(o);
    }

    public static Observation? VpnObservation(DateTimeOffset now, IReadOnlyList<NetworkAdapterInfo> adapters)
    {
        var vpn = adapters.Where(a => a.Up && IsVpn(a)).ToList();
        if (vpn.Count == 0) return null;
        var o = new Observation { EventType = EventTypes.VpnAdapterPresent, Source = Source, EventTime = now };
        return o.With("count", vpn.Count.ToString(CultureInfo.InvariantCulture))
                .With("adapters", string.Join("; ", vpn.Take(8).Select(a => $"{a.Description} ({a.Kind})")))
                .With("note", "VPN aktif. Konteks saja: VPN sah sangat umum; VPN juga bisa dipakai untuk mengubah rute/latensi");
    }

    private static bool IsVpn(NetworkAdapterInfo a)
    {
        var text = a.Name + " " + a.Description;
        if (BuiltInTunnels.Any(b => text.Contains(b, StringComparison.OrdinalIgnoreCase))) return false;
        return VpnMarkers.Any(m => text.Contains(m, StringComparison.OrdinalIgnoreCase)) || a.Kind is "Ppp";
    }

    // ---------------- util ----------------

    private void Unavailable<T>(DateTimeOffset now, string check, ProbeResult<T> r)
    {
        if (!_unavailable.Add(check)) return;
        Publish(new Observation { EventType = EventTypes.CheckUnavailable, Source = Source, EventTime = now, Category = EventCategory.Coverage }
            .With("check", check).With("status", r.Status.ToString()).With("api", r.Api)
            .With("win32_error", r.ErrorCode?.ToString(CultureInfo.InvariantCulture)).With("reason", r.Detail));
    }

    private void Publish(Observation o) => _bus.TryPublish(o);
}
