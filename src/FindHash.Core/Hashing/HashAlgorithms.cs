using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace FindHash.Core.Hashing;

/// <summary>The digest algorithms FindHash can compute.</summary>
public enum HashAlgorithmId
{
    Sha256,
    Sha384,
    Sha512,
    Sha3_256,
    Sha3_384,
    Sha3_512,
    Sha1,
    Md5,
    Crc32,
    XxHash3,
    XxHash128,
}

/// <summary>How far an algorithm can be trusted against a deliberate attacker.</summary>
public enum SecurityLevel
{
    /// <summary>Modern cryptographic hash with no known practical attacks.</summary>
    Strong,

    /// <summary>Cryptographic but deprecated: practical collision attacks exist (SHA-1).</summary>
    Weak,

    /// <summary>Cryptographically broken: collisions can be produced in seconds (MD5).</summary>
    Broken,

    /// <summary>Fast non-cryptographic checksum: catches accidents, not attackers.</summary>
    Checksum,
}

/// <summary>Describes one digest algorithm: its name, size, strength and availability.</summary>
public sealed class HashAlgorithmDescriptor
{
    internal HashAlgorithmDescriptor(
        HashAlgorithmId id,
        string name,
        int digestBits,
        SecurityLevel security,
        string summary,
        HashAlgorithmName? cryptoName,
        bool isSupported,
        params string[] aliases)
    {
        Id = id;
        Name = name;
        DigestBits = digestBits;
        Security = security;
        Summary = summary;
        CryptoName = cryptoName;
        IsSupported = isSupported;
        Aliases = aliases;
    }

    public HashAlgorithmId Id { get; }

    /// <summary>Display name, e.g. <c>SHA-256</c>.</summary>
    public string Name { get; }

    public int DigestBits { get; }

    public int DigestBytes => DigestBits / 8;

    public SecurityLevel Security { get; }

    /// <summary>One sentence on what the algorithm is and where it is used.</summary>
    public string Summary { get; }

    /// <summary>False when the operating system's crypto library lacks it (SHA-3 on macOS, for example).</summary>
    public bool IsSupported { get; }

    public bool IsCryptographic => Security != SecurityLevel.Checksum;

    /// <summary>Checksums have no keyed (HMAC) construction.</summary>
    public bool SupportsHmac => IsCryptographic;

    /// <summary>Lower-case names accepted on the command line and in checksum files.</summary>
    public IReadOnlyList<string> Aliases { get; }

    internal HashAlgorithmName? CryptoName { get; }

    public override string ToString() => Name;
}

/// <summary>The catalog of algorithms, ordered strongest first.</summary>
public static class HashAlgorithms
{
    private static readonly HashAlgorithmDescriptor[] s_all =
    [
        new(HashAlgorithmId.Sha256, "SHA-256", 256, SecurityLevel.Strong,
            "The default choice: TLS certificates, code signing, Bitcoin and most download pages.",
            HashAlgorithmName.SHA256, true, "sha256", "sha-256", "sha2-256", "sha2"),
        new(HashAlgorithmId.Sha384, "SHA-384", 384, SecurityLevel.Strong,
            "Truncated SHA-512 that resists length-extension attacks; common in Subresource Integrity.",
            HashAlgorithmName.SHA384, true, "sha384", "sha-384", "sha2-384"),
        new(HashAlgorithmId.Sha512, "SHA-512", 512, SecurityLevel.Strong,
            "The largest SHA-2 digest, and often the fastest SHA-2 on 64-bit CPUs.",
            HashAlgorithmName.SHA512, true, "sha512", "sha-512", "sha2-512"),
        new(HashAlgorithmId.Sha3_256, "SHA3-256", 256, SecurityLevel.Strong,
            "Keccak sponge construction (FIPS 202): an independent design from SHA-2.",
            HashAlgorithmName.SHA3_256, SHA3_256.IsSupported, "sha3-256", "sha3_256", "sha3"),
        new(HashAlgorithmId.Sha3_384, "SHA3-384", 384, SecurityLevel.Strong,
            "384-bit member of the SHA-3 family.",
            HashAlgorithmName.SHA3_384, SHA3_384.IsSupported, "sha3-384", "sha3_384"),
        new(HashAlgorithmId.Sha3_512, "SHA3-512", 512, SecurityLevel.Strong,
            "512-bit member of the SHA-3 family.",
            HashAlgorithmName.SHA3_512, SHA3_512.IsSupported, "sha3-512", "sha3_512"),
        new(HashAlgorithmId.Sha1, "SHA-1", 160, SecurityLevel.Weak,
            "Deprecated: practical collisions since 2017 (SHAttered). Still seen in Git and old checksums.",
            HashAlgorithmName.SHA1, true, "sha1", "sha-1"),
        new(HashAlgorithmId.Md5, "MD5", 128, SecurityLevel.Broken,
            "Broken: collisions take seconds on a laptop. Only use it to compare legacy checksums.",
            HashAlgorithmName.MD5, true, "md5"),
        new(HashAlgorithmId.Crc32, "CRC-32", 32, SecurityLevel.Checksum,
            "Error-detecting code from ZIP, PNG and Ethernet. Detects corruption, not tampering.",
            null, true, "crc32", "crc-32", "crc"),
        new(HashAlgorithmId.XxHash3, "XXH3-64", 64, SecurityLevel.Checksum,
            "Extremely fast non-cryptographic hash for caches and deduplication.",
            null, true, "xxh3", "xxh3-64", "xxhash3", "xxh3_64"),
        new(HashAlgorithmId.XxHash128, "XXH3-128", 128, SecurityLevel.Checksum,
            "128-bit XXH3: fast, with a collision margin suited to large-scale deduplication.",
            null, true, "xxh128", "xxh3-128", "xxhash128", "xxh3_128"),
    ];

    private static readonly HashAlgorithmDescriptor[] s_supported = [.. s_all.Where(a => a.IsSupported)];

    /// <summary>Every algorithm FindHash knows, including ones this platform cannot compute.</summary>
    public static IReadOnlyList<HashAlgorithmDescriptor> All => s_all;

    /// <summary>The algorithms this platform can compute.</summary>
    public static IReadOnlyList<HashAlgorithmDescriptor> Supported => s_supported;

    public static HashAlgorithmDescriptor Get(HashAlgorithmId id) =>
        Array.Find(s_all, a => a.Id == id)
        ?? throw new ArgumentOutOfRangeException(nameof(id), id, "Unknown hash algorithm.");

    /// <summary>
    /// Finds an algorithm by display name or alias, ignoring case, punctuation and a trailing
    /// <c>sum</c> (so <c>SHA-256</c>, <c>sha256</c>, <c>SHA2-256</c> and <c>sha256sum</c> all resolve).
    /// </summary>
    public static bool TryFind(string? name, [NotNullWhen(true)] out HashAlgorithmDescriptor? descriptor)
    {
        descriptor = null;
        if (string.IsNullOrWhiteSpace(name))
        {
            return false;
        }

        var key = Normalize(name);
        if (key.EndsWith("sum", StringComparison.Ordinal))
        {
            key = key[..^3];
        }

        descriptor = Array.Find(s_all, a =>
            Normalize(a.Name) == key || a.Aliases.Any(alias => Normalize(alias) == key));
        return descriptor is not null;
    }

    /// <summary>Supported algorithms whose digest has exactly <paramref name="byteCount"/> bytes.</summary>
    public static IReadOnlyList<HashAlgorithmDescriptor> WithDigestLength(int byteCount) =>
        [.. s_supported.Where(a => a.DigestBytes == byteCount)];

    private static string Normalize(string value) =>
        new([.. value.Trim().ToLowerInvariant().Where(char.IsLetterOrDigit)]);
}
