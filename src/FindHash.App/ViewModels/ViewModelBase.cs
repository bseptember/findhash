using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using FindHash.App.Services;

namespace FindHash.App.ViewModels;

public abstract class ViewModelBase : ObservableObject;

/// <summary>A destination in the sidebar.</summary>
public abstract class PageViewModel : ViewModelBase
{
    public abstract string Title { get; }

    public abstract string Subtitle { get; }

    public abstract Geometry Icon { get; }

    /// <summary>Called whenever the page becomes the current one.</summary>
    public virtual void OnNavigatedTo()
    {
    }
}

/// <summary>Copies text and briefly swaps the copy icon for a check mark.</summary>
public sealed partial class CopyFeedback(IAppServices services) : ViewModelBase
{
    private int _generation;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Icon))]
    public partial bool IsCopied { get; set; }

    public Geometry Icon => IsCopied ? Icons.Check : Icons.Copy;

    public async Task CopyAsync(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return;
        }

        await services.CopyToClipboardAsync(text);
        var generation = ++_generation;
        IsCopied = true;
        await Task.Delay(1400);
        if (generation == _generation)
        {
            IsCopied = false;
        }
    }
}
