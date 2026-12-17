using System.Text;
using FindHash.Core.Identification;

namespace FindHash.Cli;

internal static class IdentifyCommand
{
    private static readonly CommandSpec s_spec = new CommandSpec()
        .Value("--plaintext", "-p").Value("--hmac-key", "-k");

    public static async Task<int> RunAsync(IReadOnlyList<string> args, CliContext context)
    {
        var parsed = s_spec.Parse(args);
        var input = parsed.Positionals.Count switch
        {
            0 => Encoding.UTF8.GetString(await context.ReadStandardInputAsync().ConfigureAwait(false)).Trim(),
            1 => parsed.Positionals[0],
            _ => throw new UsageException("identify takes one string (quote it if it contains $ or spaces)."),
        };

        var s = context.Style;
        var result = HashIdentifier.Identify(input);
        await context.Out.WriteLineAsync($"{s.Bold(result.Kind)}  {s.Dim(result.Summary)}").ConfigureAwait(false);

        foreach (var candidate in result.Candidates)
        {
            var (marker, likelihood) = candidate.Likelihood switch
            {
                Likelihood.High => (s.Green("●"), s.Green("likely  ")),
                Likelihood.Medium => (s.Yellow("●"), s.Yellow("possible")),
                _ => (s.Dim("○"), s.Dim("rare    ")),
            };
            await context.Out.WriteLineAsync($"  {marker} {candidate.Name,-28} {likelihood}  {s.Dim(candidate.Description)}").ConfigureAwait(false);
        }

        foreach (var (key, value) in result.Details)
        {
            await context.Out.WriteLineAsync($"    {s.Dim(key + ":")} {value}").ConfigureAwait(false);
        }

        var plaintext = parsed.Value("--plaintext");
        if (plaintext is null)
        {
            return result.IsRecognized ? Cli.Success : Cli.Failure;
        }

        if (result.Digest is null)
        {
            await context.Out.WriteLineAsync(s.Yellow("  Recipe search needs a raw digest (hex or Base64).")).ConfigureAwait(false);
            return Cli.Failure;
        }

        var matches = RecipeFinder.Find(result.Digest, plaintext, parsed.Value("--hmac-key"));
        await context.Out.WriteLineAsync().ConfigureAwait(false);
        if (matches.Count == 0)
        {
            await context.Out.WriteLineAsync($"{s.Red("✗")} No recipe found: tried every {result.Digest.Length * 8}-bit algorithm with trimming, casing, newline and UTF-16 variants.").ConfigureAwait(false);
            return Cli.Failure;
        }

        foreach (var match in matches)
        {
            await context.Out.WriteLineAsync($"{s.Green("✓")} {s.Bold(match.Recipe)}").ConfigureAwait(false);
            foreach (var hint in match.Hints)
            {
                await context.Out.WriteLineAsync($"    {s.Dim(hint)}").ConfigureAwait(false);
            }
        }

        return Cli.Success;
    }
}
