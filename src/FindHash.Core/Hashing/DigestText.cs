using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;
using System.Text.RegularExpressions;

namespace FindHash.Core.Hashing;

/// <summary>How a digest is written out as text.</summary>
public enum DigestFormat
{
    Hex,
    HexUpper,
    Base64,
    Base64Url,
}

/// <summary>The encoding a digest was found in when parsing text.</summary>
public enum DigestEncoding
{
    Hex,
    Base64,
    Base64Url,
}

/// <summary>Formats digests as text and parses them back, tolerating the usual variations.</summary>
public static partial class DigestText
{
    private const int MinDigestBytes = 4;

    public static string Format(ReadOnlySpan<byte> digest, DigestFormat format) => format switch
    {
        DigestFormat.Hex => Convert.ToHexStringLower(digest),
        DigestFormat.HexUpper => Convert.ToHexString(digest),
        DigestFormat.Base64 => Convert.ToBase64String(digest),
        DigestFormat.Base64Url => Base64Url.EncodeToString(digest),
        _ => throw new ArgumentOutOfRangeException(nameof(format), format, null),
    };

    /// <summary>
    /// Decodes a digest written as hex (any case, optional <c>0x</c> prefix, optional <c>:</c> or
    /// space between byte pairs) or as Base64 / Base64Url (padding optional).
    /// Hex wins when a string is valid in both. Anything shorter than 4 bytes (CRC-32) is rejected.
    /// </summary>
    public static bool TryDecode(string? text, [NotNullWhen(true)] out byte[]? bytes, out DigestEncoding encoding)
    {
        bytes = null;
        encoding = DigestEncoding.Hex;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        var value = text.Trim();
        if (SeparatedHexPairs().IsMatch(value))
        {
            value = value.Replace(":", "", StringComparison.Ordinal).Replace(" ", "", StringComparison.Ordinal);
        }

        var hex = value.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? value[2..] : value;
        if (hex.Length >= MinDigestBytes * 2 && hex.Length % 2 == 0 && IsHex(hex))
        {
            bytes = Convert.FromHexString(hex);
            return true;
        }

        if (!Base64Like().IsMatch(value))
        {
            return false;
        }

        var urlSafe = value.Contains('-') || value.Contains('_');
        var normalized = value.TrimEnd('=').Replace('+', '-').Replace('/', '_');
        if (normalized.Length % 4 == 1)
        {
            return false;
        }

        try
        {
            bytes = Base64Url.DecodeFromChars(normalized);
        }
        catch (FormatException)
        {
            return false;
        }

        encoding = urlSafe ? DigestEncoding.Base64Url : DigestEncoding.Base64;
        if (bytes.Length < MinDigestBytes)
        {
            bytes = null;
            return false;
        }

        return true;
    }

    public static bool IsHex(ReadOnlySpan<char> value)
    {
        foreach (var c in value)
        {
            if (!char.IsAsciiHexDigit(c))
            {
                return false;
            }
        }

        return !value.IsEmpty;
    }

    [GeneratedRegex("^[0-9A-Fa-f]{2}([: ])[0-9A-Fa-f]{2}(\\1[0-9A-Fa-f]{2})*$")]
    private static partial Regex SeparatedHexPairs();

    [GeneratedRegex("^(?:[A-Za-z0-9+/]+|[A-Za-z0-9_-]+)={0,2}$")]
    private static partial Regex Base64Like();
}
