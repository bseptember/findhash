using System.Security.Cryptography;
using System.Text;
using FindHash.Core.Hashing;

namespace FindHash.Core.Identification;

/// <summary>An exact way a known plaintext turns into the target digest.</summary>
/// <param name="Algorithm">The algorithm that produced the digest.</param>
/// <param name="Keyed">True when the match is an HMAC with the supplied key.</param>
/// <param name="Recipe">Formula notation, e.g. <c>SHA-256(lower(trim(text)) + "\n")</c>.</param>
/// <param name="Hints">Plain-language explanations of each deviation from hashing the text as-is.</param>
public sealed record RecipeMatch(HashAlgorithmDescriptor Algorithm, bool Keyed, string Recipe, IReadOnlyList<string> Hints)
{
    /// <summary>True when the text was hashed exactly as typed, as UTF-8, with nothing added.</summary>
    public bool IsExact => Hints.Count == 0;
}

/// <summary>
/// "I have the input and the output, what happened in between?" Tries every algorithm with the
/// right digest length against the usual suspects: trailing newlines from <c>echo</c>, CRLF,
/// stray whitespace, lower-casing (hashed-email normalization), UTF-16 instead of UTF-8, and an
/// optional HMAC key.
/// </summary>
public static class RecipeFinder
{
    private static readonly Transform[] s_transforms =
    [
        new("text", null, s => s),
        new("trim(text)", "Leading and trailing whitespace was removed before hashing.", s => s.Trim()),
        new("lower(trim(text))", "The text was trimmed and lower-cased first: the normalization ad platforms require for hashed emails.", s => s.Trim().ToLowerInvariant()),
        new("upper(trim(text))", "The text was trimmed and upper-cased first.", s => s.Trim().ToUpperInvariant()),
    ];

    private static readonly Suffix[] s_suffixes =
    [
        new(string.Empty, string.Empty, null),
        new("\n", " + \"\\n\"", "A trailing newline was hashed too. echo adds one: use echo -n or printf '%s'."),
        new("\r\n", " + \"\\r\\n\"", "A trailing Windows line ending (CRLF) was hashed too."),
    ];

    private static readonly TextEncoding[] s_encodings =
    [
        new(new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), null, null),
        new(new UnicodeEncoding(bigEndian: false, byteOrderMark: false), "utf16le", "The text was encoded as UTF-16LE (C# Encoding.Unicode, Windows wide strings) instead of UTF-8."),
    ];

    /// <summary>Finds every recipe that turns <paramref name="plaintext"/> into <paramref name="target"/>.</summary>
    public static IReadOnlyList<RecipeMatch> Find(ReadOnlySpan<byte> target, string plaintext, string? hmacKey = null)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        var matches = new List<RecipeMatch>();
        var algorithms = HashAlgorithms.WithDigestLength(target.Length);
        if (algorithms.Count == 0)
        {
            return matches;
        }

        var key = string.IsNullOrEmpty(hmacKey) ? null : Encoding.UTF8.GetBytes(hmacKey);
        var tried = new HashSet<string>(StringComparer.Ordinal);

        foreach (var transform in s_transforms)
        {
            var transformed = transform.Apply(plaintext);

            // "trim(text)" on already-trimmed text is the same input; skip the duplicate work.
            if (!tried.Add(transformed))
            {
                continue;
            }

            foreach (var suffix in s_suffixes)
            {
                foreach (var encoding in s_encodings)
                {
                    var bytes = encoding.Encoding.GetBytes(transformed + suffix.Value);
                    foreach (var algorithm in algorithms)
                    {
                        TryMatch(target, bytes, algorithm, null, transform, suffix, encoding, matches);
                        if (key is not null && algorithm.SupportsHmac)
                        {
                            TryMatch(target, bytes, algorithm, key, transform, suffix, encoding, matches);
                        }
                    }
                }
            }
        }

        return matches;
    }

    private static void TryMatch(
        ReadOnlySpan<byte> target,
        byte[] input,
        HashAlgorithmDescriptor algorithm,
        byte[]? key,
        Transform transform,
        Suffix suffix,
        TextEncoding encoding,
        List<RecipeMatch> matches)
    {
        var digest = key is null ? Hasher.Hash(algorithm.Id, input) : Hasher.Hmac(algorithm.Id, key, input);
        if (!CryptographicOperations.FixedTimeEquals(digest, target))
        {
            return;
        }

        var inner = transform.Notation + suffix.Notation;
        if (encoding.Notation is { } encodingNotation)
        {
            inner = $"{encodingNotation}({inner})";
        }

        var recipe = key is null ? $"{algorithm.Name}({inner})" : $"HMAC-{algorithm.Name}(key, {inner})";
        var hints = new List<string>();
        AddIfPresent(hints, transform.Hint);
        AddIfPresent(hints, suffix.Hint);
        AddIfPresent(hints, encoding.Hint);
        if (key is not null)
        {
            hints.Add("Keyed with the HMAC key you supplied.");
        }

        matches.Add(new RecipeMatch(algorithm, key is not null, recipe, hints));
    }

    private static void AddIfPresent(List<string> hints, string? hint)
    {
        if (hint is not null)
        {
            hints.Add(hint);
        }
    }

    private sealed record Transform(string Notation, string? Hint, Func<string, string> Apply);

    private sealed record Suffix(string Value, string Notation, string? Hint);

    private sealed record TextEncoding(Encoding Encoding, string? Notation, string? Hint);
}
