using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security;
using Microsoft.Win32;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Session;
using static RobloxChecker.Native.NativeMethods;

namespace RobloxChecker.Windows;

/// <summary>
/// Driver aktif dari Service Control Manager (SERVICE_DRIVER + SERVICE_ACTIVE; hak enumerasi diberikan ke semua pengguna) dan
/// ImagePath dari registry service. Driver yang dipetakan manual tanpa service tidak terlihat di sini (lihat DETECTION_CAPABILITY).
/// Code Integrity dari NtQuerySystemInformation(SystemCodeIntegrityInformation), tanpa admin.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class WinDriverSource : IDriverSource
{
    private const string Api = "EnumServicesStatusExW(SERVICE_DRIVER, SERVICE_ACTIVE)";

    public ProbeResult<IReadOnlyList<DriverInfo>> ActiveDrivers()
    {
        var scm = OpenSCManagerW(null, null, SC_MANAGER_ENUMERATE_SERVICE);
        if (scm == IntPtr.Zero)
        {
            var err = Marshal.GetLastWin32Error();
            return ProbeResult<IReadOnlyList<DriverInfo>>.Fail(ProbeStatus.AccessDenied, Win32Errors.Describe("OpenSCManagerW", err), "OpenSCManagerW", err);
        }
        try
        {
            var names = new List<string>(256);
            uint resume = 0;
            var size = 64 * 1024u;
            for (var attempt = 0; attempt < 16; attempt++)
            {
                var buffer = Marshal.AllocHGlobal((int)size);
                try
                {
                    var ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_ACTIVE, buffer, size,
                        out var needed, out var returned, ref resume, null);
                    var err = ok ? 0 : Marshal.GetLastWin32Error();
                    if (!ok && err != ERROR_MORE_DATA)
                        return ProbeResult<IReadOnlyList<DriverInfo>>.Fail(ProbeStatus.Error, Win32Errors.Describe(Api, err), Api, err);
                    var stride = Marshal.SizeOf<ENUM_SERVICE_STATUS_PROCESSW>();
                    for (var i = 0; i < returned; i++)
                    {
                        var e = Marshal.PtrToStructure<ENUM_SERVICE_STATUS_PROCESSW>(buffer + i * stride);
                        if (Marshal.PtrToStringUni(e.lpServiceName) is { Length: > 0 } n) names.Add(n);
                    }
                    if (ok) break;
                    size = Math.Max(size, needed + 4096);
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
            return ProbeResult<IReadOnlyList<DriverInfo>>.Ok(names.Select(n => new DriverInfo(n, ImagePathOf(n))).ToList());
        }
        finally
        {
            CloseServiceHandle(scm);
        }
    }

    /// <summary>HKLM\...\SecureBoot\State\UEFISecureBootEnabled (dibaca tanpa admin). Key tidak ada = BIOS legacy / tanpa Secure Boot.</summary>
    public ProbeResult<uint> SecureBootState()
    {
        const string key = @"SYSTEM\CurrentControlSet\Control\SecureBoot\State";
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(key);
            return k?.GetValue("UEFISecureBootEnabled") is int v
                ? ProbeResult<uint>.Ok((uint)v)
                : ProbeResult<uint>.Fail(ProbeStatus.NotFound, "nilai UEFISecureBootEnabled tidak ada (firmware BIOS legacy atau tanpa Secure Boot)", @"RegQueryValueEx HKLM\" + key);
        }
        catch (Exception e) when (e is SecurityException or UnauthorizedAccessException or IOException)
        {
            return ProbeResult<uint>.Fail(ProbeStatus.AccessDenied, e.Message, @"RegOpenKeyEx HKLM\" + key);
        }
    }

    public ProbeResult<uint> CodeIntegrityOptions()
    {
        const string api = "NtQuerySystemInformation(SystemCodeIntegrityInformation)";
        var buffer = Marshal.AllocHGlobal(8);
        try
        {
            Marshal.WriteInt32(buffer, 0, 8);
            Marshal.WriteInt32(buffer, 4, 0);
            var status = NtQuerySystemInformation(SystemCodeIntegrityInformation, buffer, 8, out _);
            return status == 0
                ? ProbeResult<uint>.Ok((uint)Marshal.ReadInt32(buffer, 4))
                : ProbeResult<uint>.Fail(ProbeStatus.Error, $"{api} gagal: NTSTATUS 0x{status:X8}", api, status);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static string? ImagePathOf(string service)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + service);
            var raw = key?.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
            return NormalizeDriverPath(raw, service);
        }
        catch (Exception e) when (e is SecurityException or UnauthorizedAccessException or IOException)
        {
            return null;
        }
    }

    /// <summary>Bentuk ImagePath driver: kosong, \SystemRoot\..., System32\..., \??\C:\..., atau %var%\....</summary>
    public static string? NormalizeDriverPath(string? raw, string service)
    {
        var windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(raw)) return Path.Combine(windir, "System32", "drivers", service + ".sys");
        var p = Environment.ExpandEnvironmentVariables(raw.Trim().Trim('"'));
        if (p.StartsWith(@"\??\", StringComparison.Ordinal)) p = p[4..];
        if (p.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) p = Path.Combine(windir, p[@"\SystemRoot\".Length..]);
        else if (p.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase) || p.StartsWith(@"SysWOW64\", StringComparison.OrdinalIgnoreCase))
            p = Path.Combine(windir, p);
        return p;
    }
}
