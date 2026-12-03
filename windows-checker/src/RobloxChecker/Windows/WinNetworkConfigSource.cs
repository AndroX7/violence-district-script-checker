using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Session;
using static RobloxChecker.Native.NativeMethods;

namespace RobloxChecker.Windows;

/// <summary>
/// Konfigurasi jaringan lokal, semuanya read-only dan tanpa admin:
/// - proxy WinINet pengguna (HKCU\...\Internet Settings) dan proxy WinHTTP mesin (WinHttpGetDefaultProxyConfiguration)
/// - store Trusted Root CurrentUser dan LocalMachine (X509Store, buka read-only)
/// - adapter jaringan (NetworkInterface)
/// Nilai dikembalikan apa adanya; Core yang menyaring apa yang ditulis ke laporan.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class WinNetworkConfigSource : INetworkConfigSource
{
    private const string InternetSettings = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    public ProbeResult<IReadOnlyList<ProxySetting>> Proxies()
    {
        var list = new List<ProxySetting>(2);
        var problems = new List<string>(0);
        try
        {
            using var k = Registry.CurrentUser.OpenSubKey(InternetSettings);
            if (k is not null)
                list.Add(new ProxySetting("WinINet (pengguna)", k.GetValue("ProxyEnable") is int e && e != 0,
                    k.GetValue("ProxyServer") as string, k.GetValue("AutoConfigURL") as string, k.GetValue("ProxyOverride") as string));
        }
        catch (Exception e) when (e is SecurityException or UnauthorizedAccessException or IOException)
        {
            problems.Add($"RegOpenKeyEx HKCU\\{InternetSettings}: {e.Message}");
        }

        var info = new WINHTTP_PROXY_INFO();
        if (WinHttpGetDefaultProxyConfiguration(ref info))
        {
            try
            {
                var server = Marshal.PtrToStringUni(info.lpszProxy);
                list.Add(new ProxySetting("WinHTTP (mesin)", info.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY && !string.IsNullOrEmpty(server),
                    server, null, Marshal.PtrToStringUni(info.lpszProxyBypass)));
            }
            finally
            {
                if (info.lpszProxy != IntPtr.Zero) GlobalFree(info.lpszProxy);
                if (info.lpszProxyBypass != IntPtr.Zero) GlobalFree(info.lpszProxyBypass);
            }
        }
        else
        {
            problems.Add(Win32Errors.Describe("WinHttpGetDefaultProxyConfiguration", Marshal.GetLastWin32Error()));
        }

        return list.Count == 0 && problems.Count > 0
            ? ProbeResult<IReadOnlyList<ProxySetting>>.Fail(ProbeStatus.Error, string.Join("; ", problems), "Proxies")
            : ProbeResult<IReadOnlyList<ProxySetting>>.Ok(list);
    }

    public ProbeResult<IReadOnlyList<RootCertInfo>> RootCertificates()
    {
        var list = new List<RootCertInfo>(512);
        var problems = new List<string>(0);
        foreach (var (location, name) in new[] { (StoreLocation.CurrentUser, @"CurrentUser\Root"), (StoreLocation.LocalMachine, @"LocalMachine\Root") })
        {
            try
            {
                using var store = new X509Store(StoreName.Root, location);
                store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                foreach (var c in store.Certificates)
                {
                    using (c)
                        list.Add(new RootCertInfo(name, c.Subject, c.Issuer, c.Thumbprint, c.NotBefore, c.NotAfter));
                }
            }
            catch (Exception e) when (e is CryptographicException or SecurityException or UnauthorizedAccessException)
            {
                problems.Add($"X509Store({name}): {e.Message}");
            }
        }
        return list.Count == 0 && problems.Count > 0
            ? ProbeResult<IReadOnlyList<RootCertInfo>>.Fail(ProbeStatus.Error, string.Join("; ", problems), "X509Store.Open")
            : ProbeResult<IReadOnlyList<RootCertInfo>>.Ok(list);
    }

    public ProbeResult<IReadOnlyList<NetworkAdapterInfo>> Adapters()
    {
        try
        {
            var list = NetworkInterface.GetAllNetworkInterfaces()
                .Select(n => new NetworkAdapterInfo(n.Name, n.Description, n.NetworkInterfaceType.ToString(), n.OperationalStatus == OperationalStatus.Up))
                .ToList();
            return ProbeResult<IReadOnlyList<NetworkAdapterInfo>>.Ok(list);
        }
        catch (NetworkInformationException e)
        {
            return ProbeResult<IReadOnlyList<NetworkAdapterInfo>>.Fail(ProbeStatus.Error, e.Message, "NetworkInterface.GetAllNetworkInterfaces", e.ErrorCode);
        }
    }
}
