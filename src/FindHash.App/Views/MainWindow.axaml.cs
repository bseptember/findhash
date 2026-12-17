using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Platform.Storage;
using FindHash.App.ViewModels;

namespace FindHash.App.Views;

public sealed partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();

        // Files can be dropped anywhere in the window, whichever page is showing.
        AddHandler(DragDrop.DragOverEvent, OnDragOver);
        AddHandler(DragDrop.DragLeaveEvent, OnDragLeave);
        AddHandler(DragDrop.DropEvent, OnDrop);
    }

    private MainWindowViewModel? ViewModel => DataContext as MainWindowViewModel;

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (ViewModel is { } vm)
        {
            vm.PropertyChanged += (_, args) =>
            {
                // A new page starts at the top.
                if (args.PropertyName == nameof(MainWindowViewModel.CurrentPage))
                {
                    PageScroller.Offset = default;
                }
            };
        }
    }

    private void OnDragOver(object? sender, DragEventArgs e)
    {
        var hasFile = e.DataTransfer.Contains(DataFormat.File);
        e.DragEffects = hasFile ? DragDropEffects.Copy : DragDropEffects.None;
        if (ViewModel is { } vm)
        {
            vm.Files.IsDragOver = hasFile;
        }
    }

    private void OnDragLeave(object? sender, DragEventArgs e)
    {
        if (ViewModel is { } vm)
        {
            vm.Files.IsDragOver = false;
        }
    }

    private async void OnDrop(object? sender, DragEventArgs e)
    {
        if (ViewModel is not { } vm)
        {
            return;
        }

        vm.Files.IsDragOver = false;
        var path = e.DataTransfer.TryGetFiles()?
            .OfType<IStorageFile>()
            .Select(f => f.TryGetLocalPath())
            .FirstOrDefault(p => p is not null);

        if (path is not null)
        {
            e.DragEffects = DragDropEffects.Copy;
            await vm.OpenFileAsync(path);
        }
    }
}
