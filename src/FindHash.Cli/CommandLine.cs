namespace FindHash.Cli;

/// <summary>Bad command-line usage; reported with exit code 2.</summary>
internal sealed class UsageException(string message) : Exception(message);

/// <summary>Describes the options one command accepts.</summary>
internal sealed class CommandSpec
{
    private readonly Dictionary<string, string> _aliases = new(StringComparer.Ordinal);
    private readonly HashSet<string> _valueOptions = new(StringComparer.Ordinal);
    private readonly HashSet<string> _flags = new(StringComparer.Ordinal);

    public CommandSpec Value(string name, string? shortName = null)
    {
        _valueOptions.Add(name);
        if (shortName is not null)
        {
            _aliases[shortName] = name;
        }

        return this;
    }

    public CommandSpec Flag(string name, string? shortName = null)
    {
        _flags.Add(name);
        if (shortName is not null)
        {
            _aliases[shortName] = name;
        }

        return this;
    }

    /// <summary>
    /// Parses <c>--name value</c>, <c>--name=value</c>, <c>-n value</c> and flags. <c>--</c> ends
    /// option parsing; a lone <c>-</c> is a positional meaning standard input.
    /// </summary>
    public ParsedArguments Parse(IReadOnlyList<string> args)
    {
        var parsed = new ParsedArguments();
        var optionsEnded = false;
        for (var i = 0; i < args.Count; i++)
        {
            var arg = args[i];
            if (optionsEnded || arg == "-" || !arg.StartsWith('-'))
            {
                parsed.Positionals.Add(arg);
                continue;
            }

            if (arg == "--")
            {
                optionsEnded = true;
                continue;
            }

            string? inlineValue = null;
            var name = arg;
            var equals = arg.IndexOf('=', StringComparison.Ordinal);
            if (arg.StartsWith("--", StringComparison.Ordinal) && equals > 0)
            {
                name = arg[..equals];
                inlineValue = arg[(equals + 1)..];
            }

            if (_aliases.TryGetValue(name, out var canonical))
            {
                name = canonical;
            }

            if (_flags.Contains(name))
            {
                if (inlineValue is not null)
                {
                    throw new UsageException($"{name} does not take a value.");
                }

                parsed.SetFlag(name);
            }
            else if (_valueOptions.Contains(name))
            {
                var value = inlineValue ?? (i + 1 < args.Count ? args[++i] : throw new UsageException($"{name} needs a value."));
                parsed.AddOption(name, value);
            }
            else
            {
                throw new UsageException($"Unknown option {arg}.");
            }
        }

        return parsed;
    }
}

internal sealed class ParsedArguments
{
    private readonly Dictionary<string, List<string>> _options = new(StringComparer.Ordinal);
    private readonly HashSet<string> _flags = new(StringComparer.Ordinal);

    public List<string> Positionals { get; } = [];

    public bool Has(string flag) => _flags.Contains(flag);

    public string? Value(string name) => _options.TryGetValue(name, out var values) ? values[^1] : null;

    public IReadOnlyList<string> Values(string name) => _options.TryGetValue(name, out var values) ? values : [];

    internal void SetFlag(string name) => _flags.Add(name);

    internal void AddOption(string name, string value)
    {
        if (!_options.TryGetValue(name, out var values))
        {
            _options[name] = values = [];
        }

        values.Add(value);
    }
}
