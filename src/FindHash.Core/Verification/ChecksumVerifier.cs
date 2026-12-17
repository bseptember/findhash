using System.Security.Cryptography;
using FindHash.Core.Hashing;

namespace FindHash.Core.Verification;

public enum VerificationStatus
{
    /// <summary>A computed digest equals the expected one.</summary>
    Match,

    /// <summary>Comparable digests were computed and none of them matched.</summary>
    Mismatch,

    /// <summary>None of the computed digests could have produced the expected one.</summary>
    NotComparable,
}

/// <summary>The result of checking computed digests against a published checksum.</summary>
public sealed record VerificationOutcome(
    VerificationStatus Status,
    ExpectedDigest Expected,
    DigestResult? MatchedDigest,
    IReadOnlyList<HashAlgorithmDescriptor> CompatibleAlgorithms)
{
    public bool IsMatch => Status == VerificationStatus.Match;
}

public static class ChecksumVerifier
{
    /// <summary>
    /// The algorithms that could have produced <paramref name="expected"/>: the one it names, or
    /// every supported algorithm with the same digest length.
    /// </summary>
    public static IReadOnlyList<HashAlgorithmDescriptor> CompatibleAlgorithms(ExpectedDigest expected)
    {
        ArgumentNullException.ThrowIfNull(expected);
        if (expected.NamesUnknownAlgorithm)
        {
            return [];
        }

        if (expected.AlgorithmHint is { } hint)
        {
            return hint.IsSupported && hint.DigestBytes == expected.Bytes.Length ? [hint] : [];
        }

        return HashAlgorithms.WithDigestLength(expected.Bytes.Length);
    }

    /// <summary>Compares in constant time against every compatible computed digest.</summary>
    public static VerificationOutcome Verify(ExpectedDigest expected, IEnumerable<DigestResult> computed)
    {
        ArgumentNullException.ThrowIfNull(computed);
        var compatible = CompatibleAlgorithms(expected);
        var comparable = computed.Where(d => compatible.Contains(d.Algorithm)).ToList();
        if (comparable.Count == 0)
        {
            return new VerificationOutcome(VerificationStatus.NotComparable, expected, null, compatible);
        }

        var match = comparable.FirstOrDefault(d => CryptographicOperations.FixedTimeEquals(d.Digest, expected.Bytes));
        return new VerificationOutcome(
            match is null ? VerificationStatus.Mismatch : VerificationStatus.Match,
            expected,
            match,
            compatible);
    }

    /// <summary>
    /// Picks the entry for <paramref name="fileName"/> from a pasted checksum list (such as a whole
    /// SHA256SUMS file). Without a name match, a lone entry is used, otherwise the strongest
    /// entry that names no file at all.
    /// </summary>
    public static ExpectedDigest? SelectFor(IReadOnlyList<ExpectedDigest> entries, string? fileName)
    {
        ArgumentNullException.ThrowIfNull(entries);
        if (entries.Count == 0)
        {
            return null;
        }

        if (!string.IsNullOrEmpty(fileName))
        {
            var named = entries.FirstOrDefault(e =>
                e.FileName is not null &&
                string.Equals(Path.GetFileName(e.FileName.Replace('\\', '/')), fileName, StringComparison.OrdinalIgnoreCase));
            if (named is not null)
            {
                return named;
            }
        }

        return entries.Count == 1
            ? entries[0]
            : entries.Where(e => e.FileName is null).OrderByDescending(e => e.Bytes.Length).FirstOrDefault();
    }
}
