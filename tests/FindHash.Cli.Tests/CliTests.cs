using System.Text;
using System.Text.Json;
using FindHash.Core.Encryption;

namespace FindHash.Cli.Tests;

public sealed class CliTests : IDisposable
{
    private const string HelloSha256 = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
    private readonly string _directory = Directory.CreateTempSubdirectory("findhash-cli-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Fact]
    public async Task Text_defaults_to_sha256_hex()
    {
        var run = await RunAsync(["text", "hello"]);
        Assert.Equal(0, run.ExitCode);
        Assert.Equal(HelloSha256, run.Out.Trim());
    }

    [Fact]
    public async Task Standard_input_is_hashed_byte_for_byte_like_sha256sum()
    {
        var run = await RunAsync(["text"], stdin: "hello\n");
        Assert.Equal("5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03", run.Out.Trim());
    }

    [Fact]
    public async Task Multiple_algorithms_are_labelled()
    {
        var run = await RunAsync(["text", "hello", "-a", "sha256,md5", "--algorithm", "crc32"]);
        Assert.Contains($"SHA-256   {HelloSha256}", run.Out, StringComparison.Ordinal);
        Assert.Contains("MD5       5d41402abc4b2a76b9719d911017c592", run.Out, StringComparison.Ordinal);
        Assert.Contains("CRC-32    3610a686", run.Out, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Hmac_key_file_ignores_the_trailing_newline()
    {
        var keyFile = Path.Combine(_directory, "key.txt");
        await File.WriteAllTextAsync(keyFile, "pepper\n", TestContext.Current.CancellationToken);

        var run = await RunAsync(["text", "0821234567", "--hmac-key-file", keyFile]);

        Assert.Equal("7c293a96ad2cb35cea33598aad36943a0b20c1862acfd968a5ab03d0ffeb7760", run.Out.Trim());
    }

    [Fact]
    public async Task File_output_round_trips_through_check()
    {
        var file = Path.Combine(_directory, "hello.txt");
        await File.WriteAllTextAsync(file, "hello", TestContext.Current.CancellationToken);

        var hashed = await RunAsync(["file", file]);
        Assert.Equal($"{HelloSha256}  {file}", hashed.Out.Trim());

        var sums = Path.Combine(_directory, "SHA256SUMS");
        await File.WriteAllTextAsync(sums, $"{HelloSha256}  hello.txt\n{new string('0', 64)}  missing.txt\n", TestContext.Current.CancellationToken);
        var check = await RunAsync(["check", sums]);

        Assert.Equal(1, check.ExitCode);
        Assert.Contains("hello.txt: OK", check.Out, StringComparison.Ordinal);
        Assert.Contains("missing.txt: MISSING", check.Out, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Check_ignore_missing_verifies_one_download_against_a_full_release_list()
    {
        await File.WriteAllTextAsync(Path.Combine(_directory, "hello.txt"), "hello", TestContext.Current.CancellationToken);
        var sums = Path.Combine(_directory, "SHA256SUMS");
        await File.WriteAllTextAsync(sums, $"{new string('0', 64)}  other-asset.zip\n{HelloSha256}  hello.txt\n", TestContext.Current.CancellationToken);
        var nothingHere = Path.Combine(_directory, "OTHER-SUMS");
        await File.WriteAllTextAsync(nothingHere, $"{HelloSha256}  not-downloaded.zip\n", TestContext.Current.CancellationToken);

        var run = await RunAsync(["check", "--ignore-missing", sums]);
        var none = await RunAsync(["check", nothingHere, "--ignore-missing"]);

        Assert.Equal(0, run.ExitCode);
        Assert.Equal("hello.txt: OK", run.Out.Trim());
        Assert.Equal(1, none.ExitCode);
        Assert.Contains("no file was verified", none.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Verify_reports_match_and_mismatch_through_exit_codes()
    {
        var file = Path.Combine(_directory, "hello.txt");
        await File.WriteAllTextAsync(file, "hello", TestContext.Current.CancellationToken);

        var ok = await RunAsync(["verify", file, $"SHA256 (hello.txt) = {HelloSha256}"]);
        var bad = await RunAsync(["verify", file, "5d41402abc4b2a76b9719d911017c593"]);

        Assert.Equal(0, ok.ExitCode);
        Assert.Contains("✓ OK", ok.Out, StringComparison.Ordinal);
        Assert.Equal(1, bad.ExitCode);
        Assert.Contains("MISMATCH", bad.Out, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Identify_finds_the_recipe()
    {
        var run = await RunAsync(["identify", "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03", "-p", "hello"]);
        Assert.Equal(0, run.ExitCode);
        Assert.Contains("SHA-256(text + \"\\n\")", run.Out, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Encrypt_then_decrypt_with_the_environment_passphrase()
    {
        var env = new Dictionary<string, string> { ["FINDHASH_PASSPHRASE"] = "correct horse battery staple" };

        var encrypted = await RunAsync(["encrypt", "--iterations", "100000", "meet", "at", "noon"], environment: env);
        var token = encrypted.Out.Trim();
        var decrypted = await RunAsync(["decrypt"], stdin: token, environment: env);
        var wrong = await RunAsync(["decrypt", token], environment: new Dictionary<string, string> { ["FINDHASH_PASSPHRASE"] = "nope" });

        Assert.StartsWith("fh1.", token, StringComparison.Ordinal);
        Assert.Equal("meet at noon", decrypted.Out.Trim());
        Assert.Equal(1, wrong.ExitCode);
        Assert.Contains("Wrong passphrase", wrong.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Decrypt_prints_records_from_the_desktop_app_as_aligned_fields_or_json()
    {
        const string Passphrase = "violet orbit candle harbor";
        var env = new Dictionary<string, string> { ["FINDHASH_PASSPHRASE"] = Passphrase };
        var record = new RecordSecret([new RecordField("Name", "Zoë Ångström"), new RecordField("Email", "zoe@example.com")]);
        var token = Vault.Seal(record, Passphrase, Vault.MinIterations);

        var plain = await RunAsync(["decrypt", token], environment: env);
        var json = await RunAsync(["decrypt", "--json", token], environment: env);

        Assert.Equal(0, plain.ExitCode);
        Assert.Equal(["Name:  Zoë Ångström", "Email: zoe@example.com"], plain.Out.Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries));
        Assert.Equal(0, json.ExitCode);
        Assert.Contains("Zoë Ångström", json.Out, StringComparison.Ordinal);
        using var document = JsonDocument.Parse(json.Out);
        Assert.Equal("record", document.RootElement.GetProperty("kind").GetString());
        var fields = document.RootElement.GetProperty("fields").EnumerateArray().ToArray();
        Assert.Equal(["Name", "Email"], fields.Select(f => f.GetProperty("label").GetString()));
        Assert.Equal(["Zoë Ångström", "zoe@example.com"], fields.Select(f => f.GetProperty("value").GetString()));
    }

    [Fact]
    public async Task Decrypt_json_describes_text_tokens_too()
    {
        var env = new Dictionary<string, string> { ["FINDHASH_PASSPHRASE"] = "correct horse battery staple" };
        var token = Vault.Seal(new TextSecret("line one\nline \"two\""), env["FINDHASH_PASSPHRASE"], Vault.MinIterations);

        var run = await RunAsync(["decrypt", "--json"], stdin: token, environment: env);

        Assert.Equal(0, run.ExitCode);
        using var document = JsonDocument.Parse(run.Out);
        Assert.Equal("text", document.RootElement.GetProperty("kind").GetString());
        Assert.Equal("line one\nline \"two\"", document.RootElement.GetProperty("text").GetString());
    }

    [Fact]
    public async Task Passphrase_is_required_without_a_terminal()
    {
        var run = await RunAsync(["encrypt", "x"]);
        Assert.Equal(2, run.ExitCode);
        Assert.Contains("FINDHASH_PASSPHRASE", run.Error, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("bogus")]
    [InlineData("text", "--nope")]
    [InlineData("text", "x", "-a", "blake3")]
    [InlineData("text", "x", "-a", "crc32", "-k", "key")]
    public async Task Usage_errors_exit_with_code_2(params string[] args)
    {
        var run = await RunAsync(args);
        Assert.Equal(2, run.ExitCode);
        Assert.StartsWith("error:", run.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Help_and_version_succeed()
    {
        Assert.Contains("USAGE", (await RunAsync([])).Out, StringComparison.Ordinal);
        Assert.StartsWith("findhash ", (await RunAsync(["--version"])).Out, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Decrypt_reads_a_token_file_so_the_passphrase_can_still_be_typed()
    {
        const string Passphrase = "violet orbit candle harbor";
        var note = Path.Combine(_directory, "note.fh");
        var token = Vault.Seal(new TextSecret("meet at noon"), Passphrase, Vault.MinIterations);
        await File.WriteAllTextAsync(note, token + "\n", TestContext.Current.CancellationToken);

        var fromFile = await RunAsync(["decrypt", note], typedPassphrase: Passphrase);
        var fromRedirect = await RunAsync(["decrypt"], stdin: token, typedPassphrase: Passphrase);

        Assert.Equal(0, fromFile.ExitCode);
        Assert.Equal("meet at noon", fromFile.Out.Trim());
        // With the token on standard input there is no terminal left to type the passphrase on.
        Assert.Equal(2, fromRedirect.ExitCode);
        Assert.Contains("FINDHASH_PASSPHRASE", fromRedirect.Error, StringComparison.Ordinal);
    }

    // typedPassphrase simulates a terminal where the user types it. As with the real console,
    // prompts are only possible while standard input is not redirected.
    private static async Task<RunResult> RunAsync(
        string[] args,
        string? stdin = null,
        Dictionary<string, string>? environment = null,
        string? typedPassphrase = null)
    {
        var output = new StringWriter();
        var error = new StringWriter();
        var context = new CliContext
        {
            Out = output,
            Error = error,
            OpenStandardInput = () => new MemoryStream(Encoding.UTF8.GetBytes(stdin ?? string.Empty)),
            InputRedirected = stdin is not null,
            Interactive = typedPassphrase is not null && stdin is null,
            Environment = name => environment is not null && environment.TryGetValue(name, out var value) ? value : null,
            ReadSecret = _ => typedPassphrase ?? throw new InvalidOperationException("No terminal in tests."),
            Style = new Style(enabled: false),
        };

        var exitCode = await Cli.RunAsync(args, context);
        return new RunResult(exitCode, output.ToString(), error.ToString());
    }

    private sealed record RunResult(int ExitCode, string Out, string Error);
}
