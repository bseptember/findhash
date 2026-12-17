using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using FindHash.App.Services;
using FindHash.App.ViewModels;
using FindHash.App.Views;

namespace FindHash.App;

public sealed partial class App : Application
{
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var window = new MainWindow();
            window.DataContext = new MainWindowViewModel(new WindowServices(window));
            desktop.MainWindow = window;

            // `FindHash path/to/file` (or opening a file with the app) hashes it straight away.
            if (desktop.Args is [var path, ..] && File.Exists(path))
            {
                window.Opened += async (_, _) => await ((MainWindowViewModel)window.DataContext).OpenFileAsync(path);
            }
        }

        base.OnFrameworkInitializationCompleted();
    }
}
