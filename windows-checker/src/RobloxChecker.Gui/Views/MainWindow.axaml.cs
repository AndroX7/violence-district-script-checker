using System.Diagnostics;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Platform.Storage;
using RobloxChecker.Gui.ViewModels;

namespace RobloxChecker.Gui.Views;

internal sealed partial class MainWindow : Window, IUiHost
{
    private readonly MainViewModel _vm;
    private bool _closingAfterScan;

    public MainWindow()
    {
        InitializeComponent();
        _vm = new MainViewModel(this);
        DataContext = _vm;
        if (OperatingSystem.IsMacOS()) TitleContent.Margin = new Avalonia.Thickness(84, 0, 0, 0);
        Opened += (_, _) => _vm.Activate();
        _vm.CloseRequested += () =>
        {
            _closingAfterScan = true;
            Close();
        };
        KeyDown += OnKeyDown;
        Closing += OnClosing;
    }

    private void OnKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape && _vm.IsStopConfirmOpen)
        {
            _vm.CancelStopCommand.Execute(null);
            e.Handled = true;
            return;
        }
        if (e.Key == Key.Enter && _vm.IsStart && _vm.StartCommand.CanExecute(null))
        {
            _vm.StartCommand.Execute(null);
            e.Handled = true;
        }
    }

    /// <summary>
    /// Menutup jendela saat scan: minta konfirmasi dulu. Kalau dikonfirmasi, sesi dihentikan tertib (ringkasan laporan
    /// tetap tertulis) lalu jendela ditutup lewat CloseRequested.
    /// </summary>
    private void OnClosing(object? sender, WindowClosingEventArgs e)
    {
        if (_closingAfterScan) return;
        if (!_vm.RequestClose()) e.Cancel = true;
    }

    public async Task CopyAsync(string text)
    {
        if (Clipboard is { } clipboard) await clipboard.SetTextAsync(text).ConfigureAwait(true);
    }

    public async Task<string?> PickSavePathAsync(string suggestedName)
    {
        var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "Save report",
            SuggestedFileName = suggestedName,
            DefaultExtension = "txt",
            FileTypeChoices = [new FilePickerFileType("Text report") { Patterns = ["*.txt"] }],
        }).ConfigureAwait(true);
        return file?.TryGetLocalPath();
    }

    public void Reveal(string path)
    {
        try
        {
            var psi = OperatingSystem.IsWindows() ? new ProcessStartInfo("explorer.exe")
                : OperatingSystem.IsMacOS() ? new ProcessStartInfo("open") { ArgumentList = { "-R" } }
                : new ProcessStartInfo("xdg-open");
            if (OperatingSystem.IsWindows()) psi.ArgumentList.Add("/select," + path);
            else psi.ArgumentList.Add(OperatingSystem.IsMacOS() ? path : Path.GetDirectoryName(path) ?? path);
            psi.UseShellExecute = false;
            Process.Start(psi)?.Dispose();
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException) { }
    }
}
