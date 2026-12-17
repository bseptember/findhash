using System.Text;

namespace FindHash.Cli;

/// <summary>Everything a command touches outside itself, so commands run the same in tests.</summary>
internal sealed class CliContext
{
    public required TextWriter Out { get; init; }

    public required TextWriter Error { get; init; }

    public required Func<Stream> OpenStandardInput { get; init; }

    /// <summary>True when standard input is a pipe or file rather than a terminal.</summary>
    public required bool InputRedirected { get; init; }

    /// <summary>True when progress and prompts can be drawn on the terminal.</summary>
    public required bool Interactive { get; init; }

    public required Func<string, string?> Environment { get; init; }

    /// <summary>Reads a secret without echoing it.</summary>
    public required Func<string, string> ReadSecret { get; init; }

    public required Style Style { get; init; }

    public static CliContext FromConsole()
    {
        var colors = !Console.IsOutputRedirected
            && string.IsNullOrEmpty(System.Environment.GetEnvironmentVariable("NO_COLOR"))
            && System.Environment.GetEnvironmentVariable("TERM") != "dumb";

        return new CliContext
        {
            Out = Console.Out,
            Error = Console.Error,
            OpenStandardInput = Console.OpenStandardInput,
            InputRedirected = Console.IsInputRedirected,
            Interactive = !Console.IsErrorRedirected && !Console.IsInputRedirected,
            Environment = System.Environment.GetEnvironmentVariable,
            ReadSecret = ReadSecretFromConsole,
            Style = new Style(colors),
        };
    }

    public async Task<byte[]> ReadStandardInputAsync()
    {
        await using var stdin = OpenStandardInput();
        using var buffer = new MemoryStream();
        await stdin.CopyToAsync(buffer).ConfigureAwait(false);
        return buffer.ToArray();
    }

    private static string ReadSecretFromConsole(string prompt)
    {
        Console.Error.Write(prompt);
        var secret = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                break;
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                if (secret.Length > 0)
                {
                    secret.Length--;
                }
            }
            else if (!char.IsControl(key.KeyChar))
            {
                secret.Append(key.KeyChar);
            }
        }

        Console.Error.WriteLine();
        return secret.ToString();
    }
}

/// <summary>ANSI styling that switches itself off for pipes, NO_COLOR and dumb terminals.</summary>
internal sealed class Style(bool enabled)
{
    public bool Enabled { get; } = enabled;

    public string Bold(string text) => Wrap("1", text);

    public string Dim(string text) => Wrap("2", text);

    public string Green(string text) => Wrap("32", text);

    public string Red(string text) => Wrap("31", text);

    public string Yellow(string text) => Wrap("33", text);

    public string Cyan(string text) => Wrap("36", text);

    public string Magenta(string text) => Wrap("35", text);

    private string Wrap(string code, string text) => Enabled ? $"\u001b[{code}m{text}\u001b[0m" : text;
}
