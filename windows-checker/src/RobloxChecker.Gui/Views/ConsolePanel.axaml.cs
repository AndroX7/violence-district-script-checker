using System.Windows.Input;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Data.Converters;
using Avalonia.Media;
using Avalonia.Threading;
using RobloxChecker.Gui.ViewModels;

namespace RobloxChecker.Gui.Views;

internal sealed partial class ConsolePanel : UserControl
{
    public static readonly StyledProperty<bool> IsLiveProperty = AvaloniaProperty.Register<ConsolePanel, bool>(nameof(IsLive));
    public static readonly StyledProperty<ICommand?> HideCommandProperty = AvaloniaProperty.Register<ConsolePanel, ICommand?>(nameof(HideCommand));

    private MainViewModel? _vm;

    public ConsolePanel()
    {
        InitializeComponent();
        LivePart.IsVisible = false;
    }

    /// <summary>True selama scan: tampilkan indikator LIVE dan auto-scroll.</summary>
    public bool IsLive { get => GetValue(IsLiveProperty); set => SetValue(IsLiveProperty, value); }

    /// <summary>Kalau diisi (halaman hasil), tombol "Hide" muncul.</summary>
    public ICommand? HideCommand { get => GetValue(HideCommandProperty); set => SetValue(HideCommandProperty, value); }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == IsLiveProperty) LivePart.IsVisible = IsLive;
        if (change.Property == HideCommandProperty)
        {
            HideButton.Command = HideCommand;
            HideButton.IsVisible = HideCommand is not null;
        }
    }

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (_vm is not null) _vm.LogAppended -= OnAppended;
        _vm = DataContext as MainViewModel;
        if (_vm is not null) _vm.LogAppended += OnAppended;
    }

    private void OnAppended()
    {
        if (_vm is null || !_vm.AutoScroll || _vm.Log.Count == 0 || !IsEffectivelyVisible) return;
        Dispatcher.UIThread.Post(() =>
        {
            if (_vm.Log.Count > 0) Lines.ScrollIntoView(_vm.Log.Count - 1);
        }, DispatcherPriority.Background);
    }
}

internal static class LogBrushes
{
    private static readonly IBrush Cyan = new SolidColorBrush(Color.Parse("#22D8F0"));
    private static readonly IBrush Warn = new SolidColorBrush(Color.Parse("#FFB321"));
    private static readonly IBrush Bad = new SolidColorBrush(Color.Parse("#FF4D6D"));
    private static readonly IBrush Ok = new SolidColorBrush(Color.Parse("#24E39C"));
    private static readonly IBrush Sys = new SolidColorBrush(Color.Parse("#A78BFA"));
    private static readonly IBrush Soft = new SolidColorBrush(Color.Parse("#B9C8DB"));

    public static readonly IValueConverter Level = new FuncValueConverter<string, IBrush>(l => l switch
    {
        "HIGH" or "ERROR" => Bad,
        "REVIEW" => Warn,
        "OK" => Ok,
        "SYS" => Sys,
        _ => Cyan,
    });

    public static readonly IValueConverter Message = new FuncValueConverter<string, IBrush>(l => l is "HIGH" or "ERROR" ? Bad : Soft);
}
