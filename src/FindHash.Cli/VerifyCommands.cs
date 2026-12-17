using FindHash.Core.Hashing;
using FindHash.Core.Verification;

namespace FindHash.Cli;

internal static class VerifyCommands
{
    private static readonly CommandSpec s_spec = new();
    private static readonly CommandSpec s_checkSpec = new CommandSpec().Flag("--ignore-missing");

    /// <summary><c>findhash verify FILE EXPECTED</c>: EXPECTED is a digest, a checksum line or a sums file.</summary>
    public static async Task<int> VerifyAsync(IReadOnlyList<string> args, CliContext context)
    {
        var parsed = s_spec.Parse(args);
        if (parsed.Positionals.Count != 2)
        {
            throw new UsageException("verify needs a file and the expected checksum (or a checksum file).");
        }

        var (path, expectedSource) = (parsed.Positionals[0], parsed.Positionals[1]);
        if (!File.Exists(path))
        {
            throw new IOException($"{path}: no such file");
        }

        // An argument that names an existing file (and is not itself a digest) is a checksum list.
        var expectedText = File.Exists(expectedSource) && !DigestText.TryDecode(expectedSource, out _, out _)
            ? await File.ReadAllTextAsync(expectedSource).ConfigureAwait(false)
            : expectedSource;

        var entries = ChecksumParser.ParseAll(expectedText);
        if (entries.Count == 0)
        {
            throw new UsageException("Could not find a checksum in the expected value.");
        }

        var expected = ChecksumVerifier.SelectFor(entries, Path.GetFileName(path))
            ?? throw new UsageException($"No checksum for {Path.GetFileName(path)} in {expectedSource}.");

        var outcome = await VerifyFileAsync(context, path, expected).ConfigureAwait(false);
        await ReportAsync(context, path, outcome).ConfigureAwait(false);
        return outcome.Status switch
        {
            VerificationStatus.Match => Cli.Success,
            VerificationStatus.Mismatch => Cli.Failure,
            _ => Cli.UsageError,
        };
    }

    /// <summary>
    /// <c>findhash check SUMSFILE</c>: verifies every listed file, like <c>sha256sum -c</c>. With
    /// <c>--ignore-missing</c>, files that are not there are skipped, so one download can be checked
    /// against a release's full SHA256SUMS.
    /// </summary>
    public static async Task<int> CheckAsync(IReadOnlyList<string> args, CliContext context)
    {
        var parsed = s_checkSpec.Parse(args);
        var ignoreMissing = parsed.Has("--ignore-missing");
        if (parsed.Positionals.Count != 1)
        {
            throw new UsageException("check needs one checksum file (or - for standard input).");
        }

        var source = parsed.Positionals[0];
        var fromStdin = source == "-";
        var text = fromStdin
            ? System.Text.Encoding.UTF8.GetString(await context.ReadStandardInputAsync().ConfigureAwait(false))
            : await File.ReadAllTextAsync(source).ConfigureAwait(false);
        var baseDirectory = fromStdin ? Directory.GetCurrentDirectory() : Path.GetDirectoryName(Path.GetFullPath(source))!;

        var entries = ChecksumParser.ParseAll(text).Where(e => e.FileName is not null).ToList();
        if (entries.Count == 0)
        {
            throw new UsageException($"No \"checksum  filename\" lines found in {source}.");
        }

        int ok = 0, failed = 0, missing = 0;
        foreach (var entry in entries)
        {
            var path = Path.Combine(baseDirectory, entry.FileName!);
            if (!File.Exists(path))
            {
                if (!ignoreMissing)
                {
                    missing++;
                    await context.Out.WriteLineAsync($"{entry.FileName}: {context.Style.Yellow("MISSING")}").ConfigureAwait(false);
                }

                continue;
            }

            var outcome = await VerifyFileAsync(context, path, entry).ConfigureAwait(false);
            if (outcome.IsMatch)
            {
                ok++;
                await context.Out.WriteLineAsync($"{entry.FileName}: {context.Style.Green("OK")}").ConfigureAwait(false);
            }
            else
            {
                failed++;
                var reason = outcome.Status == VerificationStatus.NotComparable ? " (unsupported algorithm)" : string.Empty;
                await context.Out.WriteLineAsync($"{entry.FileName}: {context.Style.Red("FAILED")}{reason}").ConfigureAwait(false);
            }
        }

        var summary = $"{Plural.Of(ok, "file")} OK";
        if (failed > 0)
        {
            summary += $", {context.Style.Red($"{failed} FAILED")}";
        }

        if (missing > 0)
        {
            summary += $", {context.Style.Yellow($"{missing} missing")}";
        }

        if (ok + failed == 0 && ignoreMissing)
        {
            // Like sha256sum: skipping everything is not a pass.
            await context.Error.WriteLineAsync($"{context.Style.Red("error:")} {source}: no file was verified").ConfigureAwait(false);
            return Cli.Failure;
        }

        await context.Error.WriteLineAsync(context.Style.Dim(summary)).ConfigureAwait(false);
        return failed == 0 && missing == 0 ? Cli.Success : Cli.Failure;
    }

    private static async Task<VerificationOutcome> VerifyFileAsync(CliContext context, string path, ExpectedDigest expected)
    {
        var algorithms = ChecksumVerifier.CompatibleAlgorithms(expected);
        if (algorithms.Count == 0)
        {
            return ChecksumVerifier.Verify(expected, []);
        }

        var result = await HashCommands.HashFileWithProgressAsync(context, path, algorithms.Select(a => a.Id)).ConfigureAwait(false);
        return ChecksumVerifier.Verify(expected, result.Digests);
    }

    private static async Task ReportAsync(CliContext context, string path, VerificationOutcome outcome)
    {
        var s = context.Style;
        var name = Path.GetFileName(path);
        switch (outcome.Status)
        {
            case VerificationStatus.Match:
                await context.Out.WriteLineAsync($"{s.Green("✓ OK")}        {name} matches its {outcome.MatchedDigest!.Algorithm.Name} checksum").ConfigureAwait(false);
                break;
            case VerificationStatus.Mismatch:
                var tried = string.Join(" / ", outcome.CompatibleAlgorithms.Select(a => a.Name));
                await context.Out.WriteLineAsync($"{s.Red("✗ MISMATCH")}  {name} does not match ({tried}). The file is corrupt, incomplete or not the one published.").ConfigureAwait(false);
                break;
            default:
                var named = outcome.Expected.NamedAlgorithm ?? $"a {outcome.Expected.Bytes.Length * 8}-bit digest";
                await context.Out.WriteLineAsync($"{s.Yellow("? UNKNOWN")}   cannot compute {named} on this system").ConfigureAwait(false);
                break;
        }
    }
}
