using Avalonia.Data.Converters;
using Avalonia.Media;

namespace RobloxChecker.Gui.Views;

/// <summary>Converter kecil bool → brush/weight untuk template (menghindari style trigger yang panjang).</summary>
internal static class Brushes
{
    private static readonly IBrush Text = new SolidColorBrush(Color.Parse("#E8F3FF"));
    private static readonly IBrush Dim = new SolidColorBrush(Color.Parse("#566A85"));
    private static readonly IBrush Muted = new SolidColorBrush(Color.Parse("#8299B6"));
    private static readonly IBrush Warn = new SolidColorBrush(Color.Parse("#FFB321"));

    public static readonly IValueConverter RunningBackground =
        new FuncValueConverter<bool, IBrush>(b => b ? new SolidColorBrush(Color.Parse("#1222D8F0")) : Avalonia.Media.Brushes.Transparent);

    public static readonly IValueConverter RunningBorder =
        new FuncValueConverter<bool, IBrush>(b => b ? new SolidColorBrush(Color.Parse("#3822D8F0")) : Avalonia.Media.Brushes.Transparent);

    public static readonly IValueConverter BoldWhenTrue =
        new FuncValueConverter<bool, FontWeight>(b => b ? FontWeight.Bold : FontWeight.Normal);

    public static readonly IValueConverter DimWhenTrue = new FuncValueConverter<bool, IBrush>(b => b ? Dim : Text);

    public static readonly IValueConverter WarnWhenTrue = new FuncValueConverter<bool, IBrush>(b => b ? Warn : Muted);

    /// <summary>Heartbeat engine scan: hijau saat hidup, merah saat macet.</summary>
    public static readonly IValueConverter BadWhenTrueElseOk =
        new FuncValueConverter<bool, IBrush>(b => b ? new SolidColorBrush(Color.Parse("#FF4D6D")) : new SolidColorBrush(Color.Parse("#24E39C")));

    private static readonly IBrush Bad = new SolidColorBrush(Color.Parse("#FF4D6D"));
    private static readonly IBrush Ok = new SolidColorBrush(Color.Parse("#24E39C"));
    private static readonly IBrush Off = new SolidColorBrush(Color.Parse("#26344A"));
    private static readonly IBrush Soft = new SolidColorBrush(Color.Parse("#C9D6E6"));

    public static readonly IValueConverter BarFill = new FuncValueConverter<bool, IBrush>(b => b ? Bad : Off);

    public static readonly IValueConverter BadWhenTrue = new FuncValueConverter<bool, IBrush>(b => b ? Bad : Soft);

    /// <summary>Angka nol tampil hijau (desain hasil CLEAN).</summary>
    public static readonly IValueConverter HighCount = new FuncValueConverter<bool, IBrush>(zero => zero ? Ok : Bad);

    public static readonly IValueConverter ReviewCount = new FuncValueConverter<bool, IBrush>(zero => zero ? Ok : Warn);

    public static readonly IValueConverter Geometry = new FuncValueConverter<string, Avalonia.Media.Geometry?>(s =>
        string.IsNullOrEmpty(s) ? null : StreamGeometry.Parse(s));
}
