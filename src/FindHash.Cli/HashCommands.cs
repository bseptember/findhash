using System.Globalization;
using System.Text;
using FindHash.Core.Hashing;

namespace FindHash.Cli;

internal static class HashCommands
{
    private static readonly CommandSpec s_textSpec = new CommandSpec()
        .Value("--algorithm", "-a").Value("--format", "-f").Value("--hmac-key", "-k").Value("--hmac-key-file");

    private static readonly CommandSpec s_fileSpec = new CommandSpec()
        .Value("--algorithm", "-a").Value("--format", "-f");

    public static async Task<int> TextAsync(IReadOnlyList<string> args, CliContext context)
    {
        var parsed = s_textSpec.Parse(args);
        var algorithms = ParseAlgorithms(parsed.Values("--algorithm"));
        var format = ParseFormat(parsed.Value("--format"));
        var key = await ReadHmacKeyAsync(parsed).ConfigureAwait(false);
        if (key is not null && algorithms.FirstOrDefault(a => !a.SupportsHmac) is { } checksum)
        {
            throw new UsageException($"{checksum.Name} is a checksum and has no keyed (HMAC) form.");
        }

        // No text (or "-") hashes standard input byte-for-byte, exactly like sha256sum would.
        List<(string Label, byte[] Bytes)> inputs = parsed.Positionals.Count == 0 || parsed.Positionals is ["-"]
            ? [("-", await context.ReadStandardInputAsync().ConfigureAwait(false))]
            : [.. parsed.Positionals.Select(text => (text, Encoding.UTF8.GetBytes(text)))];

        foreach (var (label, bytes) in inputs)
        {
            var digests = algorithms
                .Select(a => (Algorithm: a, Digest: key is null ? Hasher.Hash(a.Id, bytes) : Hasher.Hmac(a.Id, key, bytes)))
                .ToList();
            await WriteDigestsAsync(context, label, inputs.Count > 1, digests, format, key is not null).ConfigureAwait(false);
        }

        return Cli.Success;
    }

    public static async Task<int> FileAsync(IReadOnlyList<string> args, CliContext context)
    {
        var parsed = s_fileSpec.Parse(args);
        if (parsed.Positionals.Count == 0)
        {
            throw new UsageException("file needs at least one path.");
        }

        var algorithms = ParseAlgorithms(parsed.Values("--algorithm"));
        var format = ParseFormat(parsed.Value("--format"));
        var exitCode = Cli.Success;

        foreach (var path in parsed.Positionals)
        {
            if (Directory.Exists(path))
            {
                await context.Error.WriteLineAsync($"{context.Style.Red("error:")} {path}: is a directory").ConfigureAwait(false);
                exitCode = Cli.Failure;
                continue;
            }

            if (!File.Exists(path))
            {
                await context.Error.WriteLineAsync($"{context.Style.Red("error:")} {path}: no such file").ConfigureAwait(false);
                exitCode = Cli.Failure;
                continue;
            }

            var result = await HashFileWithProgressAsync(context, path, algorithms.Select(a => a.Id)).ConfigureAwait(false);
            if (algorithms.Count == 1)
            {
                // Identical to sha256sum output, so `sha256sum -c` can check what we write.
                await context.Out.WriteLineAsync($"{result.Digests[0].Format(format)}  {path}").ConfigureAwait(false);
                continue;
            }

            await context.Out.WriteLineAsync(
                $"{context.Style.Bold(path)}  {context.Style.Dim($"{Cli.FormatBytes(result.Length)} in {result.Elapsed.TotalSeconds:0.00} s · {Cli.FormatBytes(result.BytesPerSecond)}/s")}")
                .ConfigureAwait(false);
            foreach (var digest in result.Digests)
            {
                await context.Out.WriteLineAsync($"  {context.Style.Cyan(digest.Algorithm.Name.PadRight(9))} {digest.Format(format)}").ConfigureAwait(false);
            }
        }

        return exitCode;
    }

    public static int Algorithms(CliContext context)
    {
        var s = context.Style;
        context.Out.WriteLine(s.Bold($"{"ALGORITHM",-10} {"BITS",5}  {"CLASS",-9}  NOTES"));
        foreach (var algorithm in HashAlgorithms.All)
        {
            var security = algorithm.Security switch
            {
                SecurityLevel.Strong => s.Green("strong   "),
                SecurityLevel.Weak => s.Yellow("weak     "),
                SecurityLevel.Broken => s.Red("broken   "),
                _ => s.Dim("checksum "),
            };
            var availability = algorithm.IsSupported ? string.Empty : s.Red(" [not available on this OS]");
            context.Out.WriteLine($"{algorithm.Name,-10} {algorithm.DigestBits,5}  {security}  {algorithm.Summary}{availability}");
        }

        return Cli.Success;
    }

    internal static async Task<StreamHashResult> HashFileWithProgressAsync(CliContext context, string path, IEnumerable<HashAlgorithmId> algorithms)
    {
        var showProgress = context.Interactive && new FileInfo(path).Length > 64L * 1024 * 1024;
        var progress = showProgress
            ? new InlineProgress(p => context.Error.Write(
                $"\r{context.Style.Dim($"hashing {Path.GetFileName(path)}  {p.Fraction ?? 0:P0}  {Cli.FormatBytes(p.BytesPerSecond)}/s")}   "))
            : null;

        var result = await StreamHasher.HashFileAsync(path, algorithms, progress).ConfigureAwait(false);
        if (showProgress)
        {
            await context.Error.WriteAsync("\r\u001b[2K").ConfigureAwait(false);
        }

        return result;
    }

    internal static IReadOnlyList<HashAlgorithmDescriptor> ParseAlgorithms(IReadOnlyList<string> values)
    {
        var names = values
            .SelectMany(v => v.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .ToList();
        if (names.Count == 0)
        {
            return [HashAlgorithms.Get(HashAlgorithmId.Sha256)];
        }

        if (names.Any(n => n.Equals("all", StringComparison.OrdinalIgnoreCase)))
        {
            return HashAlgorithms.Supported;
        }

        var result = new List<HashAlgorithmDescriptor>();
        foreach (var name in names)
        {
            if (!HashAlgorithms.TryFind(name, out var descriptor))
            {
                throw new UsageException($"Unknown algorithm \"{name}\". Run findhash algorithms to list them.");
            }

            if (!descriptor.IsSupported)
            {
                throw new UsageException($"{descriptor.Name} is not available on this operating system.");
            }

            if (!result.Contains(descriptor))
            {
                result.Add(descriptor);
            }
        }

        return result;
    }

    internal static DigestFormat ParseFormat(string? value) => value switch
    {
        null or "hex" => DigestFormat.Hex,
        "HEX" or "upper" => DigestFormat.HexUpper,
        "base64" or "b64" => DigestFormat.Base64,
        "base64url" or "b64url" => DigestFormat.Base64Url,
        _ => throw new UsageException($"Unknown format \"{value}\". Use hex, HEX, base64 or base64url."),
    };

    private static async Task<byte[]?> ReadHmacKeyAsync(ParsedArguments parsed)
    {
        var inline = parsed.Value("--hmac-key");
        var file = parsed.Value("--hmac-key-file");
        if (inline is not null && file is not null)
        {
            throw new UsageException("Use either --hmac-key or --hmac-key-file, not both.");
        }

        if (file is not null)
        {
            // A trailing newline from `echo key > file` is almost never meant to be part of the key.
            var text = await File.ReadAllTextAsync(file).ConfigureAwait(false);
            return Encoding.UTF8.GetBytes(text.TrimEnd('\r', '\n'));
        }

        return inline is null ? null : Encoding.UTF8.GetBytes(inline);
    }

    private static async Task WriteDigestsAsync(
        CliContext context,
        string label,
        bool labelEachLine,
        List<(HashAlgorithmDescriptor Algorithm, byte[] Digest)> digests,
        DigestFormat format,
        bool keyed)
    {
        if (digests.Count == 1)
        {
            var digest = DigestText.Format(digests[0].Digest, format);
            await context.Out.WriteLineAsync(labelEachLine ? $"{digest}  {label}" : digest).ConfigureAwait(false);
            return;
        }

        if (labelEachLine)
        {
            await context.Out.WriteLineAsync(context.Style.Bold(label)).ConfigureAwait(false);
        }

        foreach (var (algorithm, digest) in digests)
        {
            var name = keyed ? $"HMAC-{algorithm.Name}" : algorithm.Name;
            var indent = labelEachLine ? "  " : string.Empty;
            await context.Out.WriteLineAsync(
                $"{indent}{context.Style.Cyan(name.PadRight(keyed ? 14 : 9))} {DigestText.Format(digest, format)}")
                .ConfigureAwait(false);
        }
    }

    private sealed class InlineProgress(Action<HashProgress> report) : IProgress<HashProgress>
    {
        public void Report(HashProgress value) => report(value);
    }
}

internal static class Plural
{
    public static string Of(int count, string noun) =>
        $"{count.ToString(CultureInfo.InvariantCulture)} {noun}{(count == 1 ? string.Empty : "s")}";
}
