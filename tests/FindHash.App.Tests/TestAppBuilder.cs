using Avalonia;
using Avalonia.Headless;

[assembly: AvaloniaTestApplication(typeof(FindHash.App.Tests.TestAppBuilder))]

namespace FindHash.App.Tests;

/// <summary>Runs the real application (styles, templates, fonts) on Avalonia's headless platform, rendered by Skia.</summary>
public static class TestAppBuilder
{
    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>()
            .UseSkia()
            .WithInterFont()
            .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false });
}
