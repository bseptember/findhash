using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using FindHash.Core.Encryption;

namespace FindHash.Cli;

internal static class VaultCommands
{
    public const string PassphraseVariable = "FINDHASH_PASSPHRASE";

    private static readonly CommandSpec s_encryptSpec = new CommandSpec().Value("--iterations");
    private static readonly CommandSpec s_decryptSpec = new CommandSpec().Flag("--json");

    public static async Task<int> EncryptAsync(IReadOnlyList<string> args, CliContext context)
    {
        var parsed = s_encryptSpec.Parse(args);
        var iterations = Vault.DefaultIterations;
        if (parsed.Value("--iterations") is { } text
            && (!int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out iterations)
                || iterations is < Vault.MinIterations or > Vault.MaxIterations))
        {
            throw new UsageException($"--iterations must be between {Vault.MinIterations:N0} and {Vault.MaxIterations:N0}.");
        }

        var plaintext = parsed.Positionals.Count == 0 || parsed.Positionals is ["-"]
            ? Encoding.UTF8.GetString(await context.ReadStandardInputAsync().ConfigureAwait(false))
            : string.Join(' ', parsed.Positionals);

        var passphrase = GetPassphrase(context, confirm: true);
        WarnIfWeak(context, passphrase);
        await context.Out.WriteLineAsync(Vault.Seal(new TextSecret(plaintext), passphrase, iterations)).ConfigureAwait(false);
        return Cli.Success;
    }

    public static async Task<int> DecryptAsync(IReadOnlyList<string> args, CliContext context)
    {
        var parsed = s_decryptSpec.Parse(args);
        var token = parsed.Positionals.Count switch
        {
            0 => Encoding.UTF8.GetString(await context.ReadStandardInputAsync().ConfigureAwait(false)),
            1 when parsed.Positionals[0] == "-" => Encoding.UTF8.GetString(await context.ReadStandardInputAsync().ConfigureAwait(false)),
            1 => await ReadTokenArgumentAsync(parsed.Positionals[0]).ConfigureAwait(false),
            _ => throw new UsageException("decrypt takes one token, or a file holding one."),
        };

        if (!Vault.LooksLikeToken(token))
        {
            throw new InvalidTokenException($"Not a FindHash token: it should start with \"{Vault.TokenPrefix}\".");
        }

        var payload = Vault.Open(token, GetPassphrase(context, confirm: false));
        if (parsed.Has("--json"))
        {
            await context.Out.WriteLineAsync(ToJson(payload)).ConfigureAwait(false);
            return Cli.Success;
        }

        switch (payload)
        {
            case TextSecret text:
                await context.Out.WriteAsync(text.Text.EndsWith('\n') ? text.Text : text.Text + Environment.NewLine).ConfigureAwait(false);
                break;
            case RecordSecret record:
                var width = record.Fields.Count == 0 ? 0 : record.Fields.Max(f => f.Label.Length);
                foreach (var field in record.Fields)
                {
                    await context.Out.WriteLineAsync($"{context.Style.Dim((field.Label + ":").PadRight(width + 1))} {field.Value}").ConfigureAwait(false);
                }

                break;
        }

        return Cli.Success;
    }

    /// <summary>
    /// A token, or a file holding one. Reading the file here rather than through <c>&lt; note.fh</c>
    /// keeps standard input on the terminal, so the passphrase can still be prompted for.
    /// </summary>
    private static async Task<string> ReadTokenArgumentAsync(string argument) =>
        !Vault.LooksLikeToken(argument) && File.Exists(argument)
            ? await File.ReadAllTextAsync(argument).ConfigureAwait(false)
            : argument;

    private static string GetPassphrase(CliContext context, bool confirm)
    {
        var fromEnvironment = context.Environment(PassphraseVariable);
        if (!string.IsNullOrEmpty(fromEnvironment))
        {
            return fromEnvironment;
        }

        if (!context.Interactive)
        {
            throw new UsageException($"No terminal to prompt on: set {PassphraseVariable}.");
        }

        var passphrase = context.ReadSecret("Passphrase: ");
        if (passphrase.Length == 0)
        {
            throw new UsageException("A passphrase is required.");
        }

        if (confirm && context.ReadSecret("Repeat passphrase: ") != passphrase)
        {
            throw new UsageException("The passphrases do not match.");
        }

        return passphrase;
    }

    private static void WarnIfWeak(CliContext context, string passphrase)
    {
        var strength = PassphraseStrength.Estimate(passphrase);
        if (strength.Level is StrengthLevel.VeryWeak or StrengthLevel.Weak)
        {
            context.Error.WriteLine($"{context.Style.Yellow("warning:")} {strength.Label.ToLowerInvariant()} passphrase. {strength.Advice}");
        }
    }

    /// <summary>
    /// One object whatever the token holds, so scripts can rely on <c>kind</c>:
    /// <c>{"kind":"text","text":…}</c> or <c>{"kind":"record","fields":[{"label":…,"value":…}]}</c>.
    /// </summary>
    private static string ToJson(SecretPayload payload)
    {
        using var buffer = new MemoryStream();
        var options = new JsonWriterOptions { Indented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
        using (var writer = new Utf8JsonWriter(buffer, options))
        {
            writer.WriteStartObject();
            switch (payload)
            {
                case TextSecret text:
                    writer.WriteString("kind", "text");
                    writer.WriteString("text", text.Text);
                    break;
                case RecordSecret record:
                    writer.WriteString("kind", "record");
                    writer.WriteStartArray("fields");
                    foreach (var field in record.Fields)
                    {
                        writer.WriteStartObject();
                        writer.WriteString("label", field.Label);
                        writer.WriteString("value", field.Value);
                        writer.WriteEndObject();
                    }

                    writer.WriteEndArray();
                    break;
            }

            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(buffer.ToArray());
    }
}
