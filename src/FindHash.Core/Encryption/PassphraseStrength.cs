using System.Text.RegularExpressions;

namespace FindHash.Core.Encryption;

public enum StrengthLevel
{
    Empty,
    VeryWeak,
    Weak,
    Fair,
    Strong,
    VeryStrong,
}

/// <summary>A rough, honest strength estimate for a passphrase.</summary>
public sealed record StrengthEstimate(StrengthLevel Level, double Bits, string Label, string Advice)
{
    /// <summary>0..1 for progress-bar style meters.</summary>
    public double Score => Level switch
    {
        StrengthLevel.Empty => 0,
        StrengthLevel.VeryWeak => 0.12,
        StrengthLevel.Weak => 0.32,
        StrengthLevel.Fair => 0.55,
        StrengthLevel.Strong => 0.8,
        _ => 1,
    };
}

/// <summary>
/// Character-pool entropy with penalties for repeats, runs and well-known passwords. Not zxcvbn,
/// but it never calls "Password1!" strong.
/// </summary>
public static partial class PassphraseStrength
{
    private static readonly HashSet<string> s_common = new(StringComparer.Ordinal)
    {
        "password", "passw0rd", "p@ssw0rd", "p@ssword", "123456", "1234567", "12345678", "123456789",
        "1234567890", "12345", "qwerty", "qwerty123", "qwertyuiop", "abc123", "111111", "000000",
        "123123", "654321", "666666", "121212", "7777777", "admin", "letmein", "welcome", "monkey",
        "dragon", "iloveyou", "football", "baseball", "sunshine", "princess", "master", "login",
        "starwars", "trustno1", "hello", "freedom", "whatever", "shadow", "superman", "batman",
        "michael", "secret", "test", "changeme", "1q2w3e4r", "zaq12wsx", "asdfgh", "asdf", "solo",
        "mustang", "access", "flower", "loveme", "pokemon", "hunter2", "correcthorsebatterystaple",
    };

    public static StrengthEstimate Estimate(string? passphrase)
    {
        if (string.IsNullOrEmpty(passphrase))
        {
            return new StrengthEstimate(StrengthLevel.Empty, 0, "No passphrase", "Choose a passphrase to encrypt with.");
        }

        var lower = passphrase.Trim().ToLowerInvariant();
        if (s_common.Contains(lower) || s_common.Contains(lower.TrimEnd('!', '.', '?', '1', '2', '3')))
        {
            return new StrengthEstimate(StrengthLevel.VeryWeak, 0, "Very weak", "This is one of the most common passwords: it is guessed first.");
        }

        // "P@ssw0rd2024!" is "password" with the decorations crackers try first: capitals, l33t
        // substitutions, and digits, years or symbols at either end.
        if (IsDecoratedCommonPassword(lower) || IsDecoratedCommonPassword(lower[..SmallestPeriod(lower)]))
        {
            return new StrengthEstimate(StrengthLevel.Weak, Math.Min(Estimate(lower, passphrase), 30), "Weak",
                "Built on a common password: capitals, digits, years and symbol swaps are tried early. Use random words instead.");
        }

        var bits = Estimate(lower, passphrase);
        var (level, label, advice) = bits switch
        {
            < 28 => (StrengthLevel.VeryWeak, "Very weak", "Trivial to guess. Try four or more random words."),
            < 40 => (StrengthLevel.Weak, "Weak", "Add length: a few random words beat symbol substitutions."),
            < 60 => (StrengthLevel.Fair, "Fair", "Acceptable for low-value secrets. Longer is better."),
            < 80 => (StrengthLevel.Strong, "Strong", "Strong. 600,000 PBKDF2 iterations slow guessing further."),
            _ => (StrengthLevel.VeryStrong, "Very strong", "Excellent."),
        };

        return new StrengthEstimate(level, bits, label, advice);
    }

    private static double Estimate(string lower, string passphrase)
    {
        // A repeated chunk ("passwordpassword", "abcabcabc") is worth one copy plus the repeat.
        var period = SmallestPeriod(lower);
        if (period < lower.Length)
        {
            var chunk = passphrase.Trim()[..period];
            return Estimate(chunk.ToLowerInvariant(), chunk) + Math.Log2(lower.Length / period);
        }

        var pool = 0;
        if (passphrase.Any(char.IsAsciiLetterLower))
        {
            pool += 26;
        }

        if (passphrase.Any(char.IsAsciiLetterUpper))
        {
            pool += 26;
        }

        if (passphrase.Any(char.IsAsciiDigit))
        {
            pool += 10;
        }

        if (passphrase.Any(c => c == ' '))
        {
            pool += 1;
        }

        if (passphrase.Any(c => char.IsAscii(c) && !char.IsAsciiLetterOrDigit(c) && c != ' '))
        {
            pool += 33;
        }

        if (passphrase.Any(c => !char.IsAscii(c)))
        {
            pool += 100;
        }

        // Characters that repeat or continue a run (aaaa, 1234, abcd) add almost nothing.
        var bitsPerChar = Math.Log2(Math.Max(pool, 2));
        var bits = bitsPerChar;
        for (var i = 1; i < passphrase.Length; i++)
        {
            var step = passphrase[i] - passphrase[i - 1];
            bits += step is 0 or 1 or -1 ? 1 : bitsPerChar;
        }

        // A year is one of about a hundred likely values, not four random digits.
        foreach (Match year in Year().Matches(passphrase))
        {
            bits -= Math.Max(0, (year.Length * bitsPerChar) - 7);
        }

        return Math.Max(bits, 0);
    }

    private static bool IsDecoratedCommonPassword(string lower)
    {
        var core = lower.Trim(s_decorations);
        if (core.Length < 3)
        {
            return false;
        }

        var plain = new string([.. core.Select(c => c switch
        {
            '@' or '4' => 'a',
            '0' => 'o',
            '1' or '!' => 'i',
            '3' => 'e',
            '$' or '5' => 's',
            '7' => 't',
            _ => c,
        })]);
        return s_common.Contains(core) || s_common.Contains(plain) || s_common.Contains(plain.Replace('i', 'l'));
    }

    private static int SmallestPeriod(string text)
    {
        for (var period = 1; period <= text.Length / 2; period++)
        {
            if (text.Length % period == 0 && text.AsSpan(period).SequenceEqual(text.AsSpan(0, text.Length - period)))
            {
                return period;
            }
        }

        return text.Length;
    }

    private static readonly char[] s_decorations = [.. "0123456789!@#$%^&*()-_=+.,?~ "];

    [GeneratedRegex(@"(?:19|20)\d\d")]
    private static partial Regex Year();
}
