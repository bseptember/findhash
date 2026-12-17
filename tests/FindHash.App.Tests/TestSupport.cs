using Avalonia;
using Avalonia.Controls;
using Avalonia.Styling;
using Avalonia.Threading;
using Avalonia.VisualTree;
using FindHash.App.Services;
using FindHash.App.ViewModels;
using FindHash.App.Views;

namespace FindHash.App.Tests;

/// <summary>Stands in for the clipboard and file picker.</summary>
internal sealed class FakeServices : IAppServices
{
    public string? Clipboard { get; private set; }

    public string? FileToPick { get; set; }

    public Task CopyToClipboardAsync(string text)
    {
        Clipboard = text;
        return Task.CompletedTask;
    }

    public Task<string?> PickFileAsync() => Task.FromResult(FileToPick);

    public void SetDarkTheme(bool dark) =>
        Application.Current!.RequestedThemeVariant = dark ? ThemeVariant.Dark : ThemeVariant.Light;
}

internal sealed class AppHarness
{
    private AppHarness(MainWindow window, MainWindowViewModel viewModel, FakeServices services)
    {
        Window = window;
        ViewModel = viewModel;
        Services = services;
    }

    public MainWindow Window { get; }

    public MainWindowViewModel ViewModel { get; }

    public FakeServices Services { get; }

    public static AppHarness Open(double width = 1240, double height = 820)
    {
        Application.Current!.RequestedThemeVariant = ThemeVariant.Dark;
        var services = new FakeServices();
        var viewModel = new MainWindowViewModel(services);
        viewModel.Encrypt.Iterations = 100_000; // the minimum the format accepts; keeps tests quick
        var window = new MainWindow { DataContext = viewModel, Width = width, Height = height };
        window.Show();
        Settle();
        return new AppHarness(window, viewModel, services);
    }

    /// <summary>Runs queued UI work (bindings, layout) to completion.</summary>
    public static void Settle() => Dispatcher.UIThread.RunJobs();

    public T Find<T>(Func<T, bool>? predicate = null)
        where T : Visual
    {
        Settle();
        return Window.GetVisualDescendants().OfType<T>().First(x => predicate?.Invoke(x) ?? true);
    }

    public IEnumerable<T> FindAll<T>()
        where T : Visual
    {
        Settle();
        return Window.GetVisualDescendants().OfType<T>();
    }

    public TextBox TextBox(string automationName) =>
        Find<TextBox>(t => Avalonia.Automation.AutomationProperties.GetName(t) == automationName);

    /// <summary>Waits for background work (hashing, key derivation) to report back on the UI thread.</summary>
    public static async Task WaitUntil(Func<bool> condition, int timeoutMs = 20_000)
    {
        var deadline = Environment.TickCount64 + timeoutMs;
        while (!condition())
        {
            if (Environment.TickCount64 > deadline)
            {
                throw new TimeoutException("The UI did not reach the expected state.");
            }

            await Task.Delay(15);
            Settle();
        }
    }
}
