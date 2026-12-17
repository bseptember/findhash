using System.Globalization;
using System.Text.RegularExpressions;
using FindHash.Core.Hashing;

namespace FindHash.Core.Insights;

public enum Exposure
{
    /// <summary>Nothing to say (empty input).</summary>
    None,

    /// <summary>Hard to recover from its hash.</summary>
    Low,

    /// <summary>Recoverable with moderate effort.</summary>
    Medium,

    /// <summary>Recoverable from its hash almost instantly.</summary>
    High,
}

/// <summary>Why a value's hash does or does not hide the value.</summary>
public sealed record InputInsight(Exposure Exposure, string Title, string Detail);

/// <summary>
/// Explains how easily a hashed value can be recovered by guessing. Hashing personal data
/// (phone numbers, emails, names) without a secret key is not anonymization: the input space is
/// small enough to enumerate, so the hash can be reversed by trying every candidate.
/// </summary>
public static partial class InputInsights
{
    /// <summary>
    /// Ballpark guesses per second for one current high-end consumer GPU, from published hashcat
    /// benchmarks. Orders of magnitude, not promises.
    /// </summary>
    public static double GuessesPerSecond(HashAlgorithmId algorithm) => algorithm switch
    {
        HashAlgorithmId.Md5 => 1.6e11,
        HashAlgorithmId.Sha1 => 5e10,
        HashAlgorithmId.Sha256 => 2.2e10,
        HashAlgorithmId.Sha384 or HashAlgorithmId.Sha512 => 7e9,
        HashAlgorithmId.Sha3_256 or HashAlgorithmId.Sha3_384 or HashAlgorithmId.Sha3_512 => 5e9,
        _ => 1e11,
    };

    public static InputInsight Analyze(string? input, HashAlgorithmId algorithm, bool keyed)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return new InputInsight(Exposure.None, string.Empty, string.Empty);
        }

        if (keyed)
        {
            return new InputInsight(Exposure.Low, "Protected by your key",
                "HMAC needs the secret key to test a guess, so this hash cannot be reversed by enumeration. Keep the key secret.");
        }

        var value = input.Trim();
        var name = HashAlgorithms.Get(algorithm).Name;
        var rate = GuessesPerSecond(algorithm);

        if (PhoneLike().IsMatch(value) && value.Count(char.IsAsciiDigit) >= 4)
        {
            var digits = value.Count(char.IsAsciiDigit);
            var space = Math.Pow(10, digits);
            return new InputInsight(Exposure.High,
                $"{digits} digits: only {FormatCount(space)} possibilities",
                $"One GPU tries every {digits}-digit {name} hash in {FormatDuration(space / rate)}. Hashing alone does not hide it: turn on a keyed hash (HMAC).");
        }

        if (EmailLike().IsMatch(value))
        {
            return new InputInsight(Exposure.High, "Email addresses are guessable",
                "Attackers hash billions of leaked and marketing addresses and look for a match. Use a keyed hash (HMAC) for pseudonymization.");
        }

        if (value.Length <= 24 && NameLike().IsMatch(value))
        {
            return new InputInsight(Exposure.High, "Names and words are in every wordlist",
                "Common names and dictionary words fall to a dictionary attack in milliseconds. Use a keyed hash (HMAC).");
        }

        var bits = EstimateBits(value);
        var seconds = Math.Pow(2, bits) / rate;
        return bits < 64
            ? new InputInsight(Exposure.Medium, $"About {bits:0} bits of entropy",
                $"Brute force over this character set takes {FormatDuration(seconds)} on one GPU, or less with smart guessing.")
            : new InputInsight(Exposure.Low, "Hard to brute-force",
                "High-entropy input. If it identifies a person, a keyed hash (HMAC) is still the right tool.");
    }

    internal static double EstimateBits(string value)
    {
        var pool = 0;
        if (value.Any(char.IsAsciiLetterLower))
        {
            pool += 26;
        }

        if (value.Any(char.IsAsciiLetterUpper))
        {
            pool += 26;
        }

        if (value.Any(char.IsAsciiDigit))
        {
            pool += 10;
        }

        if (value.Any(c => !char.IsAsciiLetterOrDigit(c)))
        {
            pool += 33;
        }

        return value.Length * Math.Log2(Math.Max(pool, 2));
    }

    internal static string FormatCount(double value) => value switch
    {
        < 1e3 => value.ToString("N0", CultureInfo.InvariantCulture),
        < 1e6 => $"{value / 1e3:0.#} thousand",
        < 1e9 => $"{value / 1e6:0.#} million",
        < 1e12 => $"{value / 1e9:0.#} billion",
        < 1e15 => $"{value / 1e12:0.#} trillion",
        _ => $"10^{Math.Log10(value):0}",
    };

    internal static string FormatDuration(double seconds) => seconds switch
    {
        < 1 => "under a second",
        < 90 => About(seconds, "second"),
        < 90 * 60 => About(seconds / 60, "minute"),
        < 36 * 3600 => About(seconds / 3600, "hour"),
        < 365 * 86400 => About(seconds / 86400, "day"),
        < 1e6 * 365 * 86400 => About(seconds / (365 * 86400), "year"),
        _ => "longer than a million years",
    };

    private static string About(double amount, string unit)
    {
        var rounded = Math.Max(1, Math.Round(amount));
        return rounded == 1 ? $"about a{(unit == "hour" ? "n" : "")} {unit}" : $"about {FormatCount(rounded)} {unit}s";
    }

    [GeneratedRegex(@"^\+?[\d\s().-]{4,24}$")]
    private static partial Regex PhoneLike();

    [GeneratedRegex(@"^[^@\s]+@[^@\s]+\.[^@\s]+$")]
    private static partial Regex EmailLike();

    [GeneratedRegex(@"^[\p{L}][\p{L}\s'.-]*$")]
    private static partial Regex NameLike();
}
