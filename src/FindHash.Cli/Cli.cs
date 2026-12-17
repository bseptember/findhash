using System.Globalization;
using System.Reflection;
using FindHash.Core.Encryption;

namespace FindHash.Cli;

internal static class Cli
{
    public const int Success = 0;
    public const int Failure = 1;
    public const int UsageError = 2;

    public static string Version { get; } =
        typeof(Cli).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]
        ?? "2.0.0";

    public static async Task<int> RunAsync(IReadOnlyList<string> args, CliContext context)
    {
        if (args.Count == 0 || args[0] is "-h" or "--help" or "help")
        {
            await context.Out.WriteAsync(HelpText(context.Style)).ConfigureAwait(false);
            return Success;
        }

        if (args[0] is "-V" or "--version" or "version")
        {
            await context.Out.WriteLineAsync($"findhash {Version}").ConfigureAwait(false);
            return Success;
        }

        var rest = args.Skip(1).ToArray();
        try
        {
            return args[0] switch
            {
                "text" => await HashCommands.TextAsync(rest, context).ConfigureAwait(false),
                "file" => await HashCommands.FileAsync(rest, context).ConfigureAwait(false),
                "algorithms" or "algos" => HashCommands.Algorithms(context),
                "verify" => await VerifyCommands.VerifyAsync(rest, context).ConfigureAwait(false),
                "check" => await VerifyCommands.CheckAsync(rest, context).ConfigureAwait(false),
                "identify" or "id" => await IdentifyCommand.RunAsync(rest, context).ConfigureAwait(false),
                "encrypt" => await VaultCommands.EncryptAsync(rest, context).ConfigureAwait(false),
                "decrypt" => await VaultCommands.DecryptAsync(rest, context).ConfigureAwait(false),
                _ => throw new UsageException($"Unknown command \"{args[0]}\". Run findhash --help."),
            };
        }
        catch (UsageException ex)
        {
            await context.Error.WriteLineAsync($"{context.Style.Red("error:")} {ex.Message}").ConfigureAwait(false);
            return UsageError;
        }
        catch (VaultException ex)
        {
            await context.Error.WriteLineAsync($"{context.Style.Red("✗")} {ex.Message}").ConfigureAwait(false);
            return Failure;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            await context.Error.WriteLineAsync($"{context.Style.Red("error:")} {ex.Message}").ConfigureAwait(false);
            return Failure;
        }
    }

    public static string FormatBytes(double bytes)
    {
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        var unit = 0;
        while (bytes >= 1000 && unit < units.Length - 1)
        {
            bytes /= 1000;
            unit++;
        }

        return unit == 0
            ? $"{bytes.ToString("0", CultureInfo.InvariantCulture)} B"
            : $"{bytes.ToString(bytes < 10 ? "0.0" : "0", CultureInfo.InvariantCulture)} {units[unit]}";
    }

    private static string HelpText(Style s) => $"""
        {s.Bold("findhash")} {Version} {s.Dim("— hash, verify, identify and encrypt")}

        {s.Bold("USAGE")}
          findhash <command> [options]

        {s.Bold("COMMANDS")}
          {s.Cyan("text")} [TEXT...]           Hash text, or standard input when no text is given
          {s.Cyan("file")} PATH...             Hash files with any number of algorithms in one pass
          {s.Cyan("verify")} PATH EXPECTED     Check a file against a checksum, checksum line or SHA256SUMS file
          {s.Cyan("check")} SUMSFILE           Verify every file a checksum file lists (like sha256sum -c)
          {s.Cyan("identify")} STRING          Work out what kind of hash, token or digest a string is
          {s.Cyan("encrypt")} [TEXT...]        Encrypt text with a passphrase (AES-256-GCM + PBKDF2)
          {s.Cyan("decrypt")} [TOKEN|FILE]     Decrypt a FindHash token, given directly or in a file
          {s.Cyan("algorithms")}               List supported algorithms

        {s.Bold("OPTIONS")}
          -a, --algorithm LIST     sha256 (default), sha384, sha512, sha3-256, sha1, md5, crc32,
                                   xxh3, xxh128, or "all". Comma-separated or repeated.
          -f, --format FORMAT      hex (default), HEX, base64 or base64url
          -k, --hmac-key KEY       text: keyed hash (HMAC). identify: also try HMAC with KEY
              --hmac-key-file PATH Read the HMAC key from a file instead of the command line
          -p, --plaintext TEXT     identify: find the exact recipe that turns TEXT into the hash
              --iterations N       encrypt: PBKDF2 iterations (default {Vault.DefaultIterations:N0})
              --json               decrypt: print the contents as one JSON object
              --ignore-missing     check: skip listed files that are not there

          Passphrases are prompted for without echo, or read from {s.Bold("FINDHASH_PASSPHRASE")}.

        {s.Bold("EXAMPLES")}
          findhash text hello -a sha256,md5
          printf hello | findhash text -f base64
          findhash file ubuntu.iso -a all
          findhash verify ubuntu.iso SHA256SUMS
          findhash identify 5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03 -p hello
          findhash encrypt "meet at noon" > note.fh && findhash decrypt note.fh

        """;
}
