using Avalonia;
using Avalonia.Controls;
using Avalonia.Input.Platform;
using Avalonia.Platform.Storage;
using Avalonia.Styling;

namespace FindHash.App.Services;

/// <summary>What view models need from the platform. Faked in UI tests.</summary>
public interface IAppServices
{
    Task CopyToClipboardAsync(string text);

    Task<string?> PickFileAsync();

    void SetDarkTheme(bool dark);
}

/// <summary>The real implementation, backed by a window's clipboard and storage provider.</summary>
public sealed class WindowServices(TopLevel topLevel) : IAppServices
{
    public async Task CopyToClipboardAsync(string text)
    {
        if (topLevel.Clipboard is { } clipboard)
        {
            await clipboard.SetTextAsync(text);
        }
    }

    public async Task<string?> PickFileAsync()
    {
        var files = await topLevel.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Choose a file to hash",
            AllowMultiple = false,
        });

        return files.Count > 0 ? files[0].TryGetLocalPath() : null;
    }

    public void SetDarkTheme(bool dark)
    {
        if (Application.Current is { } app)
        {
            app.RequestedThemeVariant = dark ? ThemeVariant.Dark : ThemeVariant.Light;
        }
    }
}
