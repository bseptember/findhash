using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using FindHash.App.Services;

namespace FindHash.App.ViewModels;

public sealed partial class MainWindowViewModel : ViewModelBase
{
    private readonly IAppServices _services;

    public MainWindowViewModel(IAppServices services)
    {
        _services = services;
        Hash = new HashTextViewModel(services, this);
        Files = new FileHashViewModel(services);
        Encrypt = new EncryptViewModel(services, this);
        Identify = new IdentifyViewModel(this);
        Pages = [Hash, Files, Encrypt, Identify];
        CurrentPage = Hash;
    }

    public HashTextViewModel Hash { get; }

    public FileHashViewModel Files { get; }

    public EncryptViewModel Encrypt { get; }

    public IdentifyViewModel Identify { get; }

    public IReadOnlyList<PageViewModel> Pages { get; }

    public string Version => $"v{typeof(MainWindowViewModel).Assembly.GetName().Version?.ToString(3)}";

    [ObservableProperty]
    public partial PageViewModel CurrentPage { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ThemeIcon), nameof(ThemeTip))]
    public partial bool IsDarkTheme { get; set; } = true;

    public Geometry ThemeIcon => IsDarkTheme ? Icons.Sun : Icons.Moon;

    public string ThemeTip => IsDarkTheme ? "Switch to light theme" : "Switch to dark theme";

    public void Navigate(PageViewModel page) => CurrentPage = page;

    /// <summary>A file dropped anywhere on the window is hashed on the Files page.</summary>
    public async Task OpenFileAsync(string path)
    {
        Navigate(Files);
        await Files.HashFileAsync(path);
    }

    [RelayCommand]
    private void ToggleTheme()
    {
        IsDarkTheme = !IsDarkTheme;
        _services.SetDarkTheme(IsDarkTheme);
    }

    partial void OnCurrentPageChanged(PageViewModel value) => value?.OnNavigatedTo();
}
