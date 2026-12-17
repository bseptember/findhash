using System.Text;
using FindHash.Core.Hashing;

namespace FindHash.Core.Tests;

public class HashingTests
{
    // Known-answer vectors, cross-checked against Python's hashlib, zlib and xxhash.
    [Theory]
    [InlineData(HashAlgorithmId.Md5, "900150983cd24fb0d6963f7d28e17f72")]
    [InlineData(HashAlgorithmId.Sha1, "a9993e364706816aba3e25717850c26c9cd0d89d")]
    [InlineData(HashAlgorithmId.Sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")]
    [InlineData(HashAlgorithmId.Sha384, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7")]
    [InlineData(HashAlgorithmId.Sha512, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")]
    [InlineData(HashAlgorithmId.Sha3_256, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")]
    [InlineData(HashAlgorithmId.Sha3_384, "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25")]
    [InlineData(HashAlgorithmId.Sha3_512, "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0")]
    [InlineData(HashAlgorithmId.XxHash3, "78af5f94892f3950")]
    [InlineData(HashAlgorithmId.XxHash128, "06b05ab6733a618578af5f94892f3950")]
    public void Hash_of_abc_matches_reference(HashAlgorithmId id, string expectedHex)
    {
        SkipIfUnsupported(id);
        Assert.Equal(expectedHex, Convert.ToHexStringLower(Hasher.Hash(id, "abc")));
    }

    [Fact]
    public void Crc32_check_value_is_canonical_big_endian()
    {
        // The CRC-32 "check" value from the CRC catalogue; System.IO.Hashing emits it little-endian.
        Assert.Equal("cbf43926", Convert.ToHexStringLower(Hasher.Hash(HashAlgorithmId.Crc32, "123456789")));
    }

    [Theory]
    [InlineData(HashAlgorithmId.Sha256, "Jefe", "what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")]
    [InlineData(HashAlgorithmId.Md5, "Jefe", "what do ya want for nothing?", "750c783e6ab0b503eaa86e310a5db738")]
    [InlineData(HashAlgorithmId.Sha3_256, "key", "The quick brown fox jumps over the lazy dog", "8c6e0683409427f8931711b10ca92a506eb1fafa48fadd66d76126f47ac2c333")]
    public void Hmac_matches_rfc_vectors(HashAlgorithmId id, string key, string message, string expectedHex)
    {
        SkipIfUnsupported(id);
        Assert.Equal(expectedHex, Convert.ToHexStringLower(Hasher.Compute(id, message, key)));
    }

    [Fact]
    public void Checksums_have_no_hmac()
    {
        Assert.Throws<NotSupportedException>(() => Hasher.Hmac(HashAlgorithmId.Crc32, [1, 2], [3]));
        Assert.Throws<NotSupportedException>(() => Hasher.CreateIncremental(HashAlgorithmId.XxHash3, [1]));
    }

    [Fact]
    public void Incremental_hashing_in_odd_chunks_equals_one_shot()
    {
        var data = TestData.Pattern(200_003);
        foreach (var algorithm in HashAlgorithms.Supported)
        {
            using var hasher = Hasher.CreateIncremental(algorithm.Id);
            var offset = 0;
            var chunk = 1;
            while (offset < data.Length)
            {
                var length = Math.Min(chunk, data.Length - offset);
                hasher.Append(data.AsSpan(offset, length));
                offset += length;
                chunk = (chunk * 7 % 9973) + 1;
            }

            Assert.Equal(Hasher.Hash(algorithm.Id, data), hasher.GetHashAndReset());
        }
    }

    [Fact]
    public async Task Stream_hasher_computes_many_algorithms_in_one_parallel_pass()
    {
        // 3 MiB + 17 bytes: several full chunks plus a ragged tail.
        var data = TestData.Pattern((3 * 1024 * 1024) + 17);
        var algorithms = new[]
        {
            HashAlgorithmId.Md5, HashAlgorithmId.Sha1, HashAlgorithmId.Sha256, HashAlgorithmId.Sha512,
            HashAlgorithmId.Crc32, HashAlgorithmId.XxHash3, HashAlgorithmId.XxHash128,
        };

        using var stream = new MemoryStream(data);
        var result = await StreamHasher.HashAsync(stream, algorithms, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(data.Length, result.Length);
        Assert.Equal("7114d559ffda7029526064baa992a30d", result.Get(HashAlgorithmId.Md5)!.Hex);
        Assert.Equal("da6de52b0377c05cb5717f7517861dc0eb7ba169", result.Get(HashAlgorithmId.Sha1)!.Hex);
        Assert.Equal("fe2aaf82bfa2ffec207a0c6fa7ce7d4af268d67e2672fdaec675f3f9b65d0854", result.Get(HashAlgorithmId.Sha256)!.Hex);
        Assert.Equal("ffc05de5fba9d792394f2047713dde4c7af417fea57de040d9f0dd50780bb5e0292e76b93b4ea4e77cd3ca7f385bb285fe34830c0c0110e712dfaabfe97d9d87", result.Get(HashAlgorithmId.Sha512)!.Hex);
        Assert.Equal("887a6ee4", result.Get(HashAlgorithmId.Crc32)!.Hex);
        Assert.Equal("fb45fcd49e8371b7", result.Get(HashAlgorithmId.XxHash3)!.Hex);
        Assert.Equal("a8d2aaa87f9b2799fb45fcd49e8371b7", result.Get(HashAlgorithmId.XxHash128)!.Hex);
    }

    [Fact]
    public async Task File_hashing_reports_progress_up_to_the_full_length()
    {
        var path = Path.Combine(Path.GetTempPath(), $"findhash-{Guid.NewGuid():N}.bin");
        var data = TestData.Pattern((5 * 1024 * 1024) + 3);
        await File.WriteAllBytesAsync(path, data, TestContext.Current.CancellationToken);
        try
        {
            var reports = new List<HashProgress>();
            var progress = new SynchronousProgress<HashProgress>(reports.Add);
            var result = await StreamHasher.HashFileAsync(path, [HashAlgorithmId.Sha256], progress, TestContext.Current.CancellationToken);

            Assert.Equal(Hasher.Hash(HashAlgorithmId.Sha256, data), result.Digests[0].Digest);
            Assert.NotEmpty(reports);
            Assert.Equal(data.Length, reports[^1].BytesProcessed);
            Assert.Equal(1.0, reports[^1].Fraction);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task Hashing_honours_cancellation()
    {
        using var stream = new MemoryStream(TestData.Pattern(4 * 1024 * 1024));
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => StreamHasher.HashAsync(stream, [HashAlgorithmId.Sha256], cancellationToken: cts.Token));
    }

    [Fact]
    public async Task Empty_stream_hashes_to_the_empty_digest()
    {
        using var stream = new MemoryStream();
        var result = await StreamHasher.HashAsync(stream, [HashAlgorithmId.Sha256], cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", result.Digests[0].Hex);
    }

    [Theory]
    [InlineData("SHA-256", HashAlgorithmId.Sha256)]
    [InlineData("sha256sum", HashAlgorithmId.Sha256)]
    [InlineData("SHA2-256", HashAlgorithmId.Sha256)]
    [InlineData("sha3_256", HashAlgorithmId.Sha3_256)]
    [InlineData("XXH128", HashAlgorithmId.XxHash128)]
    [InlineData("crc32", HashAlgorithmId.Crc32)]
    [InlineData("md5sum", HashAlgorithmId.Md5)]
    public void Algorithms_resolve_by_name_or_alias(string name, HashAlgorithmId expected)
    {
        Assert.True(HashAlgorithms.TryFind(name, out var descriptor));
        Assert.Equal(expected, descriptor.Id);
    }

    [Fact]
    public void Unknown_algorithm_names_do_not_resolve()
    {
        Assert.False(HashAlgorithms.TryFind("blake3", out _));
        Assert.False(HashAlgorithms.TryFind("", out _));
    }

    [Theory]
    [InlineData("0x2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824", DigestEncoding.Hex)]
    [InlineData("2c:f2:4d:ba:5f:b0:a3:0e:26:e8:3b:2a:c5:b9:e2:9e:1b:16:1e:5c:1f:a7:42:5e:73:04:33:62:93:8b:98:24", DigestEncoding.Hex)]
    [InlineData("2c f2 4d ba 5f b0 a3 0e 26 e8 3b 2a c5 b9 e2 9e 1b 16 1e 5c 1f a7 42 5e 73 04 33 62 93 8b 98 24", DigestEncoding.Hex)]
    [InlineData("LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=", DigestEncoding.Base64)]
    [InlineData("LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ", DigestEncoding.Base64)]
    [InlineData("LPJNul-wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ", DigestEncoding.Base64Url)]
    public void Digests_decode_from_common_notations(string text, DigestEncoding expectedEncoding)
    {
        Assert.True(DigestText.TryDecode(text, out var bytes, out var encoding));
        Assert.Equal(expectedEncoding, encoding);
        Assert.Equal(Hasher.Hash(HashAlgorithmId.Sha256, "hello"), bytes);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("not a digest!")]
    [InlineData("abc")]
    public void Garbage_does_not_decode(string text) => Assert.False(DigestText.TryDecode(text, out _, out _));

    [Fact]
    public void Formats_round_trip()
    {
        var digest = Hasher.Hash(HashAlgorithmId.Sha256, "hello");
        foreach (var format in Enum.GetValues<DigestFormat>())
        {
            Assert.True(DigestText.TryDecode(DigestText.Format(digest, format), out var decoded, out _));
            Assert.Equal(digest, decoded);
        }
    }

    [Fact]
    public void Text_is_hashed_as_utf8()
    {
        Assert.Equal(Hasher.Hash(HashAlgorithmId.Sha256, Encoding.UTF8.GetBytes("héllo ✓")), Hasher.Hash(HashAlgorithmId.Sha256, "héllo ✓"));
    }

    private static void SkipIfUnsupported(HashAlgorithmId id) =>
        Assert.SkipUnless(HashAlgorithms.Get(id).IsSupported, $"{HashAlgorithms.Get(id).Name} is not available on this OS.");
}

internal static class TestData
{
    public static byte[] Pattern(int length)
    {
        var data = new byte[length];
        for (var i = 0; i < length; i++)
        {
            data[i] = (byte)(i % 251);
        }

        return data;
    }
}

/// <summary>Unlike Progress&lt;T&gt;, reports inline so tests can assert immediately.</summary>
internal sealed class SynchronousProgress<T>(Action<T> handler) : IProgress<T>
{
    public void Report(T value) => handler(value);
}
