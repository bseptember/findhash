using System.Buffers.Binary;
using System.IO.Hashing;
using System.Security.Cryptography;
using System.Text;

namespace FindHash.Core.Hashing;

/// <summary>An append-only hash computation, so large inputs can be hashed in chunks.</summary>
public interface IIncrementalHasher : IDisposable
{
    HashAlgorithmDescriptor Algorithm { get; }

    void Append(ReadOnlySpan<byte> data);

    /// <summary>Returns the digest in canonical (big-endian) byte order and resets the state.</summary>
    byte[] GetHashAndReset();
}

/// <summary>One-shot and incremental hashing for every algorithm in <see cref="HashAlgorithms"/>.</summary>
public static class Hasher
{
    public static byte[] Hash(HashAlgorithmId algorithm, ReadOnlySpan<byte> data)
    {
        var descriptor = GetSupported(algorithm);
        if (descriptor.CryptoName is { } name)
        {
            return CryptographicOperations.HashData(name, data);
        }

        using var hasher = CreateIncremental(algorithm);
        hasher.Append(data);
        return hasher.GetHashAndReset();
    }

    /// <summary>Hashes the UTF-8 encoding of <paramref name="text"/>.</summary>
    public static byte[] Hash(HashAlgorithmId algorithm, string text) =>
        Hash(algorithm, Encoding.UTF8.GetBytes(text));

    /// <summary>Computes an HMAC: a keyed hash that cannot be reproduced without the key.</summary>
    public static byte[] Hmac(HashAlgorithmId algorithm, ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
    {
        var descriptor = GetSupported(algorithm);
        if (descriptor.CryptoName is not { } name)
        {
            throw new NotSupportedException($"{descriptor.Name} is a checksum and has no HMAC construction.");
        }

        return CryptographicOperations.HmacData(name, key, data);
    }

    /// <summary>Hashes text, keyed with <paramref name="hmacKey"/> when one is given.</summary>
    public static byte[] Compute(HashAlgorithmId algorithm, string text, string? hmacKey = null) =>
        hmacKey is null
            ? Hash(algorithm, text)
            : Hmac(algorithm, Encoding.UTF8.GetBytes(hmacKey), Encoding.UTF8.GetBytes(text));

    /// <summary>Creates an incremental hasher, or an incremental HMAC when <paramref name="hmacKey"/> is set.</summary>
    public static IIncrementalHasher CreateIncremental(HashAlgorithmId algorithm, byte[]? hmacKey = null)
    {
        var descriptor = GetSupported(algorithm);
        if (descriptor.CryptoName is { } name)
        {
            var incremental = hmacKey is null
                ? IncrementalHash.CreateHash(name)
                : IncrementalHash.CreateHMAC(name, hmacKey);
            return new CryptographicHasher(descriptor, incremental);
        }

        if (hmacKey is not null)
        {
            throw new NotSupportedException($"{descriptor.Name} is a checksum and has no HMAC construction.");
        }

        return new ChecksumHasher(descriptor);
    }

    private static HashAlgorithmDescriptor GetSupported(HashAlgorithmId algorithm)
    {
        var descriptor = HashAlgorithms.Get(algorithm);
        if (!descriptor.IsSupported)
        {
            throw new PlatformNotSupportedException($"{descriptor.Name} is not available on this operating system.");
        }

        return descriptor;
    }

    private sealed class CryptographicHasher(HashAlgorithmDescriptor algorithm, IncrementalHash hash) : IIncrementalHasher
    {
        public HashAlgorithmDescriptor Algorithm { get; } = algorithm;

        public void Append(ReadOnlySpan<byte> data) => hash.AppendData(data);

        public byte[] GetHashAndReset() => hash.GetHashAndReset();

        public void Dispose() => hash.Dispose();
    }

    /// <summary>
    /// Wraps System.IO.Hashing. Their raw byte order differs (CRC-32 is little-endian), so digests
    /// are rebuilt from the numeric value to match the canonical output of crc32 and xxhsum.
    /// </summary>
    private sealed class ChecksumHasher(HashAlgorithmDescriptor algorithm) : IIncrementalHasher
    {
        private readonly NonCryptographicHashAlgorithm _hash = algorithm.Id switch
        {
            HashAlgorithmId.Crc32 => new Crc32(),
            HashAlgorithmId.XxHash3 => new XxHash3(),
            HashAlgorithmId.XxHash128 => new XxHash128(),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm.Name, "Not a checksum algorithm."),
        };

        public HashAlgorithmDescriptor Algorithm { get; } = algorithm;

        public void Append(ReadOnlySpan<byte> data) => _hash.Append(data);

        public byte[] GetHashAndReset()
        {
            var digest = new byte[Algorithm.DigestBytes];
            switch (_hash)
            {
                case Crc32 crc:
                    BinaryPrimitives.WriteUInt32BigEndian(digest, crc.GetCurrentHashAsUInt32());
                    break;
                case XxHash3 xxh3:
                    BinaryPrimitives.WriteUInt64BigEndian(digest, xxh3.GetCurrentHashAsUInt64());
                    break;
                case XxHash128 xxh128:
                    BinaryPrimitives.WriteUInt128BigEndian(digest, xxh128.GetCurrentHashAsUInt128());
                    break;
            }

            _hash.Reset();
            return digest;
        }

        public void Dispose()
        {
        }
    }
}
