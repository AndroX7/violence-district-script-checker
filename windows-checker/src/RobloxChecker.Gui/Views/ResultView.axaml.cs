using Avalonia.Controls;
using Avalonia.Data.Converters;
using Avalonia.Media;

namespace RobloxChecker.Gui.Views;

internal sealed partial class ResultView : UserControl
{
    public ResultView() => InitializeComponent();
}

internal static class TileBrushes
{
    private static readonly IBrush Ok = new SolidColorBrush(Color.Parse("#24E39C"));
    private static readonly IBrush Warn = new SolidColorBrush(Color.Parse("#FFB321"));
    private static readonly IBrush Muted = new SolidColorBrush(Color.Parse("#8299B6"));
    private static readonly IBrush OkSoft = new SolidColorBrush(Color.Parse("#1A24E39C"));
    private static readonly IBrush WarnSoft = new SolidColorBrush(Color.Parse("#1FFFB321"));
    private static readonly Geometry Right = StreamGeometry.Parse("M9 6l6 6-6 6");
    private static readonly Geometry Down = StreamGeometry.Parse("M6 9l6 6 6-6");

    public static readonly IValueConverter IconBackground = new FuncValueConverter<bool, IBrush>(flag => flag ? WarnSoft : OkSoft);
    public static readonly IValueConverter IconStroke = new FuncValueConverter<bool, IBrush>(flag => flag ? Warn : Ok);
    public static readonly IValueConverter State = new FuncValueConverter<string, IBrush>(s => s switch
    {
        "PASS" => Ok,
        "REVIEW" => Warn,
        _ => Muted,
    });
    public static readonly IValueConverter Chevron = new FuncValueConverter<bool, Geometry>(open => open ? Down : Right);
}
