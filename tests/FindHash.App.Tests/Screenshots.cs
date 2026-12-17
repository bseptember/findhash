using System.Security.Cryptography;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.Media.Imaging;
using Avalonia.Styling;
using FindHash.Core.Encryption;

namespace FindHash.App.Tests;

/// <summary>
/// Renders the README screenshots from the real UI. Skipped unless FINDHASH_SCREENSHOTS names an
/// output folder: <c>FINDHASH_SCREENSHOTS=docs/screenshots dotnet test tests/FindHash.App.Tests</c>.
/// A relative folder is taken from the repository root, not from the test's bin folder.
/// </summary>
public sealed class Screenshots
{
    private static readonly string? s_output = ResolveOutput(Environment.GetEnvironmentVariable("FINDHASH_SCREENSHOTS"));

    private static string? ResolveOutput(string? folder)
    {
        if (string.IsNullOrEmpty(folder) || Path.IsPathRooted(folder))
        {
            return string.IsNullOrEmpty(folder) ? null : folder;
        }

        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "FindHash.slnx")))
        {
            root = root.Parent;
        }

        return Path.GetFullPath(folder, root?.FullName ?? Environment.CurrentDirectory);
    }

    [AvaloniaFact]
    public async Task Render_readme_screenshots()
    {
        Assert.SkipUnless(s_output is not null, "Set FINDHASH_SCREENSHOTS to a folder to render the screenshots.");
        Directory.CreateDirectory(s_output);

        foreach (var dark in new[] { true, false })
        {
            var suffix = dark ? string.Empty : "-light";

            var app = Open(dark);
            FillDetails(app);
            Save(app, "hash" + suffix);

            app = Open(dark);
            await HashDownload(app);
            Save(app, "files" + suffix);

            app = Open(dark);
            await EncryptAndDecrypt(app);
            Save(app, "encrypt" + suffix);

            app = Open(dark);
            app.ViewModel.Identify.Samples.Single(s => s.Label == "The echo bug").UseCommand.Execute(null);
            app.ViewModel.Navigate(app.ViewModel.Identify);
            Save(app, "identify" + suffix);
        }

        var argon = Open(dark: true);
        argon.ViewModel.Identify.Samples.Single(s => s.Label == "Argon2id").UseCommand.Execute(null);
        argon.ViewModel.Navigate(argon.ViewModel.Identify);
        Save(argon, "identify-argon2");

        var tamper = Open(dark: true);
        await EncryptAndDecrypt(tamper);
        await tamper.ViewModel.Encrypt.History[0].TamperCommand.ExecuteAsync(null);
        Save(tamper, "tamper");
    }

    private static AppHarness Open(bool dark)
    {
        var app = AppHarness.Open();
        app.ViewModel.Encrypt.Iterations = Vault.DefaultIterations;
        if (!dark)
        {
            app.ViewModel.ToggleThemeCommand.Execute(null);
        }

        Assert.Equal(dark ? ThemeVariant.Dark : ThemeVariant.Light, Application.Current!.ActualThemeVariant);
        return app;
    }

    private static void FillDetails(AppHarness app)
    {
        var fields = app.ViewModel.Hash.Fields;
        fields[0].Value = "Ada Lovelace";
        fields[1].Value = "ada@example.com";
        fields[2].Value = "0821234567";
    }

    private static async Task HashDownload(AppHarness app)
    {
        var folder = Environment.GetEnvironmentVariable("FINDHASH_SCREENSHOT_DOWNLOADS")
            ?? Path.Combine(Path.GetTempPath(), "Downloads");
        Directory.CreateDirectory(folder);
        var path = Path.Combine(folder, "findhash-2.0.0-win-x64.zip");
        if (!File.Exists(path))
        {
            var data = new byte[48_213_771];
            new Random(2).NextBytes(data);
            await File.WriteAllBytesAsync(path, data, TestContext.Current.CancellationToken);
        }

        await app.ViewModel.OpenFileAsync(path);
        var sha256 = Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken)));
        app.ViewModel.Files.ExpectedText = $"{sha256}  findhash-2.0.0-win-x64.zip";
        await AppHarness.WaitUntil(() => app.ViewModel.Files.IsMatch);
    }

    private static async Task EncryptAndDecrypt(AppHarness app)
    {
        FillDetails(app);
        var encrypt = app.ViewModel.Encrypt;
        app.ViewModel.Navigate(encrypt);
        encrypt.Passphrase = "violet orbit candle harbor";

        encrypt.ModeIndex = 1;
        encrypt.CustomText = "Meet at the usual place at noon.";
        await encrypt.EncryptCommand.ExecuteAsync(null);

        encrypt.ModeIndex = 0;
        await encrypt.EncryptCommand.ExecuteAsync(null);
        await encrypt.History[0].OpenCommand.ExecuteAsync(null);
    }

    /// <summary>Grows the window to fit the whole page, then captures it at 2x.</summary>
    private static void Save(AppHarness app, string name)
    {
        var scroller = app.Find<ScrollViewer>(s => s.Name == "PageScroller");
        var needed = Math.Ceiling(scroller.Extent.Height);
        if (needed > app.Window.Height)
        {
            app.Window.Height = needed;
            AppHarness.Settle();
        }

        app.Window.SetRenderScaling(2);
        AppHarness.Settle();
        using var frame = app.Window.CaptureRenderedFrame();
        Assert.NotNull(frame);
        frame.Save(Path.Combine(s_output!, name + ".png"), PngBitmapEncoderOptions.Default);
        app.Window.Close();
    }
}
