using System.Security.Cryptography;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.Input;
using Avalonia.Input.Raw;
using Avalonia.Platform.Storage;
using FindHash.App.ViewModels;
using FindHash.App.Views;
using FindHash.Core.Encryption;

namespace FindHash.App.Tests;

public sealed class UiTests
{
    [AvaloniaFact]
    public void Every_page_renders_its_view()
    {
        var app = AppHarness.Open();
        foreach (var page in app.ViewModel.Pages)
        {
            app.ViewModel.Navigate(page);
            Type expected = page switch
            {
                HashTextViewModel => typeof(HashTextView),
                FileHashViewModel => typeof(FileHashView),
                EncryptViewModel => typeof(EncryptView),
                _ => typeof(IdentifyView),
            };

            var view = app.Find<UserControl>(v => v.GetType() == expected);
            Assert.Same(page, view.DataContext);
            Assert.True(view.Bounds.Height > 100, $"{expected.Name} has no size.");
        }
    }

    [AvaloniaFact]
    public void Sidebar_selection_changes_the_page()
    {
        var app = AppHarness.Open();
        var nav = app.Find<ListBox>(l => l.Classes.Contains("nav"));
        nav.SelectedIndex = 3;
        AppHarness.Settle();
        Assert.Same(app.ViewModel.Identify, app.ViewModel.CurrentPage);
        Assert.Equal("Identify", app.Find<TextBlock>(t => t.Classes.Contains("h1")).Text);
    }

    [AvaloniaFact]
    public void Typing_a_name_shows_its_digest_and_how_exposed_it_is()
    {
        var app = AppHarness.Open();
        var box = app.TextBox("Name");
        box.Focus();
        app.Window.KeyTextInput("Ada Lovelace");
        AppHarness.Settle();

        var field = app.ViewModel.Hash.Fields[0];
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData("Ada Lovelace"u8)), field.Digest);
        Assert.True(field.IsHighExposure);
        Assert.Contains(app.FindAll<SelectableTextBlock>(), t => t.Text == field.Digest);
    }

    [AvaloniaFact]
    public void A_secret_key_switches_to_hmac_and_lowers_exposure()
    {
        var app = AppHarness.Open();
        var hash = app.ViewModel.Hash;
        hash.Fields[1].Value = "ada@example.com";
        Assert.True(hash.Fields[1].IsHighExposure);

        hash.UseHmac = true;
        hash.HmacKey = "k3y";

        Assert.Equal(Convert.ToHexStringLower(HMACSHA256.HashData("k3y"u8, "ada@example.com"u8)), hash.Fields[1].Digest);
        Assert.True(hash.Fields[1].IsLowExposure);
    }

    [AvaloniaFact]
    public async Task Copy_puts_the_digest_on_the_clipboard_and_flashes_a_check()
    {
        var app = AppHarness.Open();
        var field = app.ViewModel.Hash.Fields[2];
        field.Value = "0821234567";

        var copying = field.CopyDigestCommand.ExecuteAsync(null);
        Assert.Equal(field.Digest, app.Services.Clipboard);
        Assert.True(field.Copy.IsCopied);
        await copying;
        Assert.False(field.Copy.IsCopied);
    }

    [AvaloniaFact]
    public async Task Dropping_a_file_anywhere_hashes_and_verifies_it()
    {
        var path = TempFile("release.zip", 3_000_000);
        var expected = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)));
        var app = AppHarness.Open();

        // A real storage item, as a drag from a file manager would carry.
        var file = await app.Window.StorageProvider.TryGetFileFromPathAsync(path);
        Assert.NotNull(file);
        var data = new DataTransfer();
        data.Add(DataTransferItem.CreateFile(file));
        app.Window.DragDrop(new Point(700, 400), RawDragEventType.DragEnter, data, DragDropEffects.Copy);
        app.Window.DragDrop(new Point(700, 400), RawDragEventType.DragOver, data, DragDropEffects.Copy);
        Assert.True(app.ViewModel.Files.IsDragOver);
        app.Window.DragDrop(new Point(700, 400), RawDragEventType.Drop, data, DragDropEffects.Copy);

        var files = app.ViewModel.Files;
        await AppHarness.WaitUntil(() => files.HasResults && !files.IsHashing);
        Assert.Same(files, app.ViewModel.CurrentPage);
        Assert.False(files.IsDragOver);
        Assert.Equal(expected, files.Results.Single(r => r.Name == "SHA-256").Digest);

        files.ExpectedText = $"{expected}  release.zip";
        AppHarness.Settle();
        Assert.Equal(VerificationState.Match, files.Verification);
        Assert.True(files.Results.Single(r => r.Name == "SHA-256").IsMatch);

        // SHA-256 matched, so the other 256-bit algorithm (SHA3-256) was not computed needlessly.
        Assert.DoesNotContain(files.Algorithms, a => a.Name == "SHA3-256" && a.IsSelected);

        // A wrong digest is only called a mismatch once every 256-bit algorithm has been tried.
        var wrong = expected[..^1] + (expected[^1] == '0' ? '1' : '0');
        files.ExpectedText = $"{wrong}  release.zip";
        await AppHarness.WaitUntil(() => files.Verification == VerificationState.Mismatch);
        Assert.False(files.IsHashing);
    }

    [AvaloniaFact]
    public async Task Pasting_a_sha3_checksum_computes_sha3_on_demand()
    {
        var path = TempFile("data.bin", 10_000);
        var app = AppHarness.Open();
        var files = app.ViewModel.Files;
        await files.HashFileAsync(path);
        Assert.DoesNotContain(files.Results, r => r.Name == "SHA3-256");

        if (!SHA3_256.IsSupported)
        {
            return;
        }

        var sha3 = Convert.ToHexStringLower(SHA3_256.HashData(File.ReadAllBytes(path)));
        files.ExpectedText = $"SHA3-256 (data.bin) = {sha3}";
        await AppHarness.WaitUntil(() => files.Verification == VerificationState.Match);
        Assert.Contains(files.Algorithms, a => a.Name == "SHA3-256" && a.IsSelected);
    }

    [AvaloniaFact]
    public async Task Details_survive_an_encrypt_decrypt_round_trip()
    {
        var app = AppHarness.Open();
        app.ViewModel.Hash.Fields[0].Value = "Ada Lovelace";
        app.ViewModel.Hash.Fields[1].Value = "ada@example.com";
        app.ViewModel.Hash.EncryptDetailsCommand.Execute(null);
        Assert.Same(app.ViewModel.Encrypt, app.ViewModel.CurrentPage);

        var encrypt = app.ViewModel.Encrypt;
        Assert.Equal(2, encrypt.DetailPreview.Count);
        encrypt.Passphrase = "violet orbit candle harbor";
        await encrypt.EncryptCommand.ExecuteAsync(null);
        var token = encrypt.LastEntry!.Token;
        Assert.StartsWith(Vault.TokenPrefix, token);

        // Clear the Hash page, then bring the details back from the token.
        app.ViewModel.Hash.Fields[0].Value = string.Empty;
        await encrypt.OpenTokenAsync(token);
        Assert.Equal(DecryptState.Success, encrypt.Outcome);
        encrypt.RestoreDetailsCommand.Execute(null);
        Assert.Equal("Ada Lovelace", app.ViewModel.Hash.Fields[0].Value);
        Assert.Same(app.ViewModel.Hash, app.ViewModel.CurrentPage);

        // Number was empty, so the token has no such field, yet its row must survive the restore.
        Assert.Equal(["Name", "Email", "Number"], app.ViewModel.Hash.Fields.Select(f => f.Label));
        Assert.Equal(string.Empty, app.ViewModel.Hash.Fields[2].Value);
    }

    [AvaloniaFact]
    public async Task The_tamper_test_needs_the_right_passphrase_to_prove_anything()
    {
        var app = AppHarness.Open();
        var encrypt = app.ViewModel.Encrypt;
        encrypt.ModeIndex = 1;
        encrypt.CustomText = "meet at noon";
        encrypt.Passphrase = "violet orbit candle harbor";
        await encrypt.EncryptCommand.ExecuteAsync(null);
        var entry = encrypt.History.Single();

        encrypt.Passphrase = "a different passphrase";
        await entry.TamperCommand.ExecuteAsync(null);
        Assert.Equal("Wrong passphrase", encrypt.OutcomeTitle);
        Assert.Equal(entry.Token, encrypt.TokenInput);

        encrypt.Passphrase = string.Empty;
        await entry.TamperCommand.ExecuteAsync(null);
        Assert.Equal("Passphrase needed", encrypt.OutcomeTitle);
    }

    [AvaloniaFact]
    public async Task Typing_a_checksum_by_hand_does_not_tick_algorithms_for_each_prefix()
    {
        var path = TempFile("typed.bin", 20_000);
        var app = AppHarness.Open();
        var files = app.ViewModel.Files;
        await files.HashFileAsync(path);
        var before = files.Algorithms.Where(a => a.IsSelected).Select(a => a.Name).ToList();
        var sha256 = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)));

        // Prefixes of 8, 16 and 32 characters look like CRC-32, XXH3-64 and XXH3-128 checksums.
        for (var length = 1; length <= sha256.Length; length++)
        {
            files.ExpectedText = sha256[..length];
            AppHarness.Settle();
        }

        await AppHarness.WaitUntil(() => files.Verification == VerificationState.Match);
        await Task.Delay(FileHashViewModel.AutoEnableDelay * 2, TestContext.Current.CancellationToken);
        AppHarness.Settle();
        Assert.Equal(before, files.Algorithms.Where(a => a.IsSelected).Select(a => a.Name));
        Assert.Equal(VerificationState.Match, files.Verification);
    }

    [AvaloniaFact]
    public async Task One_flipped_bit_or_a_wrong_passphrase_is_refused()
    {
        var app = AppHarness.Open();
        var encrypt = app.ViewModel.Encrypt;
        encrypt.ModeIndex = 1;
        encrypt.CustomText = "meet at noon";
        encrypt.Passphrase = "violet orbit candle harbor";
        await encrypt.EncryptCommand.ExecuteAsync(null);
        var entry = encrypt.History.Single();

        await entry.TamperCommand.ExecuteAsync(null);
        Assert.Equal(DecryptState.Failed, encrypt.Outcome);
        Assert.Equal("Tampering detected", encrypt.OutcomeTitle);
        Assert.Contains("was flipped inside the ciphertext", encrypt.OutcomeDetail, StringComparison.Ordinal);
        Assert.Null(encrypt.DecryptedText);
        Assert.NotEqual(entry.Token, encrypt.TokenInput);

        await entry.OpenCommand.ExecuteAsync(null);
        Assert.Equal("meet at noon", encrypt.DecryptedText);

        encrypt.Passphrase = "violet orbit candle harbour";
        await encrypt.DecryptCommand.ExecuteAsync(null);
        Assert.Equal(DecryptState.Failed, encrypt.Outcome);
        Assert.Equal("Authentication failed", encrypt.OutcomeTitle);
    }

    [AvaloniaFact]
    public async Task Unticking_an_algorithm_is_respected_while_a_checksum_is_pasted()
    {
        if (!SHA3_256.IsSupported)
        {
            return;
        }

        var path = TempFile("data.bin", 5_000);
        var app = AppHarness.Open();
        var files = app.ViewModel.Files;
        await files.HashFileAsync(path);
        var sha3 = Convert.ToHexStringLower(SHA3_256.HashData(File.ReadAllBytes(path)));
        files.ExpectedText = sha3;
        await AppHarness.WaitUntil(() => files.Verification == VerificationState.Match);

        var toggle = files.Algorithms.Single(a => a.Name == "SHA3-256");
        toggle.IsSelected = false;
        await AppHarness.WaitUntil(() => !files.IsHashing && files.HasResults);
        Assert.False(toggle.IsSelected);
        Assert.Equal(VerificationState.Warning, files.Verification);
        Assert.Contains("SHA3-256", files.VerificationDetail, StringComparison.Ordinal);
    }

    [AvaloniaFact]
    public void Encrypting_nothing_explains_why()
    {
        var app = AppHarness.Open();
        var encrypt = app.ViewModel.Encrypt;
        encrypt.Passphrase = "x";
        encrypt.EncryptCommand.Execute(null);
        Assert.NotNull(encrypt.EncryptError);
        Assert.Empty(encrypt.History);
    }

    [AvaloniaFact]
    public void Identify_names_the_hash_and_finds_the_echo_newline()
    {
        var app = AppHarness.Open();
        var identify = app.ViewModel.Identify;
        identify.Samples.Single(s => s.Label == "The echo bug").UseCommand.Execute(null);

        Assert.True(identify.IsRecognized);
        Assert.Equal("SHA-256", identify.Candidates[0].Name);
        var recipe = Assert.Single(identify.Recipes);
        Assert.Equal("SHA-256(text + \"\\n\")", recipe.Recipe);
    }

    [AvaloniaFact]
    public void Identify_hands_vault_tokens_to_the_encrypt_page()
    {
        var token = Vault.Seal(new TextSecret("hi"), "pass phrase", Vault.MinIterations);
        var app = AppHarness.Open();
        var identify = app.ViewModel.Identify;
        identify.Input = token;
        Assert.True(identify.IsVaultToken);
        Assert.Contains(identify.Details, d => d.Value.Contains("100,000", StringComparison.Ordinal));
    }

    [AvaloniaFact]
    public void Theme_toggle_switches_variant()
    {
        var app = AppHarness.Open();
        app.ViewModel.ToggleThemeCommand.Execute(null);
        Assert.Equal(Avalonia.Styling.ThemeVariant.Light, Application.Current!.ActualThemeVariant);
        app.ViewModel.ToggleThemeCommand.Execute(null);
        Assert.Equal(Avalonia.Styling.ThemeVariant.Dark, Application.Current!.ActualThemeVariant);
    }

    internal static string TempFile(string name, int length)
    {
        var dir = Directory.CreateTempSubdirectory("findhash-ui-");
        var path = Path.Combine(dir.FullName, name);
        var data = new byte[length];
        new Random(length).NextBytes(data);
        File.WriteAllBytes(path, data);
        return path;
    }
}
