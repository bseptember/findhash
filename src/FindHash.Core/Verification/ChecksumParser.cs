using System.Diagnostics.CodeAnalysis;
using System.Text.RegularExpressions;
using FindHash.Core.Hashing;

namespace FindHash.Core.Verification;

/// <summary>A published checksum, parsed from text.</summary>
/// <param name="Bytes">The decoded digest.</param>
/// <param name="Encoding">How the digest was written.</param>
/// <param name="AlgorithmHint">The algorithm named alongside the digest, when FindHash knows it.</param>
/// <param name="NamedAlgorithm">The algorithm label exactly as written, known or not.</param>
/// <param name="FileName">The file the checksum belongs to, if the line named one.</param>
/// <param name="Notation">The recognized notation, e.g. "GNU coreutils".</param>
public sealed record ExpectedDigest(
    byte[] Bytes,
    DigestEncoding Encoding,
    HashAlgorithmDescriptor? AlgorithmHint,
    string? NamedAlgorithm,
    string? FileName,
    string Notation)
{
    /// <summary>True when the checksum names an algorithm FindHash cannot compute (BLAKE2b, MD4...).</summary>
    public bool NamesUnknownAlgorithm => NamedAlgorithm is not null && AlgorithmHint is null;
}

/// <summary>
/// Reads checksums in the formats people actually paste: bare hex or Base64, <c>sha256sum</c>
/// lines (and whole SHA256SUMS files), BSD/<c>shasum --tag</c>/OpenSSL lines, Subresource
/// Integrity, OCI digests, PowerShell <c>Get-FileHash</c> rows and CertUtil output.
/// </summary>
public static partial class ChecksumParser
{
    public static bool TryParse(string? text, [NotNullWhen(true)] out ExpectedDigest? expected)
    {
        expected = ParseAll(text).FirstOrDefault();
        return expected is not null;
    }

    /// <summary>Parses every checksum found, one per line.</summary>
    public static IReadOnlyList<ExpectedDigest> ParseAll(string? text)
    {
        var results = new List<ExpectedDigest>();
        if (string.IsNullOrWhiteSpace(text))
        {
            return results;
        }

        string? carriedAlgorithm = null;
        string? carriedFile = null;
        foreach (var rawLine in text.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            // CertUtil prints "SHA256 hash of file.iso:" on the line before the digest.
            var certUtil = CertUtilHeader().Match(line);
            if (certUtil.Success)
            {
                carriedAlgorithm = certUtil.Groups["algo"].Value;
                carriedFile = certUtil.Groups["file"].Value;
                continue;
            }

            if (TryParseLine(line, out var parsed))
            {
                if (carriedAlgorithm is not null && parsed.NamedAlgorithm is null)
                {
                    HashAlgorithms.TryFind(carriedAlgorithm, out var carriedHint);
                    parsed = parsed with
                    {
                        AlgorithmHint = carriedHint,
                        NamedAlgorithm = carriedAlgorithm,
                        FileName = carriedFile,
                        Notation = "CertUtil",
                    };
                }

                results.Add(parsed);
            }

            carriedAlgorithm = null;
            carriedFile = null;
        }

        return results;
    }

    private static bool TryParseLine(string line, [NotNullWhen(true)] out ExpectedDigest? expected)
    {
        expected = null;

        var sri = SubresourceIntegrity().Match(line);
        if (sri.Success)
        {
            return TryBuild(sri.Groups["digest"].Value, sri.Groups["algo"].Value, null, "Subresource Integrity", out expected);
        }

        var prefixed = AlgorithmPrefixed().Match(line);
        if (prefixed.Success)
        {
            return TryBuild(prefixed.Groups["digest"].Value, prefixed.Groups["algo"].Value, null, "Algorithm-prefixed digest", out expected);
        }

        var bsd = BsdTag().Match(line);
        if (bsd.Success)
        {
            return TryBuild(bsd.Groups["digest"].Value, bsd.Groups["algo"].Value, bsd.Groups["file"].Value, "BSD tag (shasum --tag / openssl)", out expected);
        }

        var gnu = GnuCoreutils().Match(line);
        if (gnu.Success)
        {
            return TryBuild(gnu.Groups["digest"].Value, null, gnu.Groups["file"].Value.Trim(), "GNU coreutils (sha256sum)", out expected);
        }

        if (TryBuild(line, null, null, "Plain digest", out expected))
        {
            return true;
        }

        // Last resort: a table row or labelled line, e.g. PowerShell's
        // "SHA256   E3B0C442...   C:\file.iso" or "SHA-256 checksum: e3b0c442...".
        HashAlgorithmDescriptor? hint = null;
        string? digestToken = null;
        foreach (var token in line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries))
        {
            var candidate = token.Trim(',', ';', '(', ')', '"', '\'');
            if (digestToken is null && candidate.Length >= 8 && candidate.Length % 2 == 0 && DigestText.IsHex(candidate))
            {
                digestToken = candidate;
            }
            else if (hint is null && HashAlgorithms.TryFind(candidate, out var found))
            {
                hint = found;
            }
        }

        return digestToken is not null && TryBuild(digestToken, hint?.Name, null, "Labelled digest", out expected);
    }

    private static bool TryBuild(
        string digest,
        string? algorithm,
        string? fileName,
        string notation,
        [NotNullWhen(true)] out ExpectedDigest? expected)
    {
        expected = null;
        if (!DigestText.TryDecode(digest, out var bytes, out var encoding) || bytes.Length < 4)
        {
            return false;
        }

        HashAlgorithmDescriptor? hint = null;
        if (algorithm is not null)
        {
            HashAlgorithms.TryFind(algorithm, out hint);
        }

        expected = new ExpectedDigest(
            bytes,
            encoding,
            hint,
            algorithm,
            string.IsNullOrEmpty(fileName) ? null : fileName,
            notation);
        return true;
    }

    [GeneratedRegex(@"^(?<algo>sha256|sha384|sha512)-(?<digest>[A-Za-z0-9+/]+={0,2})$", RegexOptions.IgnoreCase)]
    private static partial Regex SubresourceIntegrity();

    [GeneratedRegex(@"^(?<algo>md5|sha1|sha-?256|sha-?384|sha-?512|sha3-(?:256|384|512)|crc32|xxh3|xxh128):(?<digest>[0-9A-Fa-f]+)$", RegexOptions.IgnoreCase)]
    private static partial Regex AlgorithmPrefixed();

    [GeneratedRegex(@"^(?<algo>[A-Za-z0-9/_-]+)\s*\((?<file>.*)\)\s*=\s*(?<digest>[A-Za-z0-9+/=_-]+)$")]
    private static partial Regex BsdTag();

    [GeneratedRegex(@"^\\?(?<digest>[0-9A-Fa-f]{8,}) [ *]?(?<file>\S.*)$")]
    private static partial Regex GnuCoreutils();

    [GeneratedRegex(@"^(?<algo>\S+) hash of (?<file>.+):$", RegexOptions.IgnoreCase)]
    private static partial Regex CertUtilHeader();
}
