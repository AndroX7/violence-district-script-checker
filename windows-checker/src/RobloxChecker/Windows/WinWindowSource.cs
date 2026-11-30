using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using RobloxChecker.Core.Model;
using RobloxChecker.Core.Session;
using static RobloxChecker.Native.NativeMethods;

namespace RobloxChecker.Windows;

/// <summary>
/// EnumWindows: PID pemilik, style, posisi, nama class, dan display affinity (disembunyikan dari capture atau tidak) jendela
/// top-level. Judul jendela dan isi layar tidak dibaca.
/// Jendela yang di-minimize atau di-cloak DWM (UWP tersembunyi) dianggap tidak terlihat.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class WinWindowSource : IWindowSource
{
    private const int MaxWindows = 4096;

    public ProbeResult<IReadOnlyList<WindowInfo>> Snapshot()
    {
        var list = new List<WindowInfo>(256);
        var cls = new char[128];
        var ok = EnumWindows((hwnd, _) =>
        {
            if (GetWindowThreadProcessId(hwnd, out var pid) == 0) return true;   // jendela sudah hilang
            var visible = IsWindowVisible(hwnd) && !IsIconic(hwnd) && !Cloaked(hwnd);
            if (!GetWindowRect(hwnd, out var r)) r = default;
            var len = GetClassNameW(hwnd, cls, cls.Length);
            list.Add(new WindowInfo((int)pid, len > 0 ? new string(cls, 0, len) : "",
                unchecked((uint)GetWindowLongPtr(hwnd, GWL_STYLE).ToInt64()), unchecked((uint)GetWindowLongPtr(hwnd, GWL_EXSTYLE).ToInt64()),
                r.Left, r.Top, r.Right, r.Bottom, visible, GetWindowDisplayAffinity(hwnd, out var affinity) ? affinity : 0));
            return list.Count < MaxWindows;
        }, IntPtr.Zero);
        if (!ok && list.Count == 0)
        {
            var err = Marshal.GetLastWin32Error();
            if (err != 0) return ProbeResult<IReadOnlyList<WindowInfo>>.Fail(ProbeStatus.Error, Win32Errors.Describe("EnumWindows", err), "EnumWindows", err);
        }
        return ProbeResult<IReadOnlyList<WindowInfo>>.Ok(list);
    }

    private static bool Cloaked(IntPtr hwnd) =>
        DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED, out var cloaked, sizeof(int)) == 0 && cloaked != 0;
}
