using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using RobloxChecker.Gui.Services;
using RobloxChecker.Gui.Views;

namespace RobloxChecker.Gui;

public sealed class App : Application
{
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            desktop.MainWindow = new MainWindow();
            desktop.Exit += (_, _) => EmbeddedConfig.Cleanup();
        }
        base.OnFrameworkInitializationCompleted();
    }
}
