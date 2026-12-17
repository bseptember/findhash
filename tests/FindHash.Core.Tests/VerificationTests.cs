using FindHash.Core.Hashing;
using FindHash.Core.Verification;

namespace FindHash.Core.Tests;

public class VerificationTests
{
    private const string HelloSha256 = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

    [Fact]
    public void Parses_gnu_coreutils_lines_including_binary_marker()
    {
        Assert.True(ChecksumParser.TryParse($"{HelloSha256}  ubuntu.iso", out var text));
        Assert.Equal("ubuntu.iso", text.FileName);
        Assert.Null(text.AlgorithmHint);

        Assert.True(ChecksumParser.TryParse($"{HelloSha256} *ubuntu.iso", out var binary));
        Assert.Equal("ubuntu.iso", binary.FileName);
    }

    [Theory]
    [InlineData($"SHA256 (ubuntu.iso) = {HelloSha256}")]
    [InlineData($"SHA2-256(ubuntu.iso)= {HelloSha256}")]
    public void Parses_bsd_and_openssl_tags(string line)
    {
        Assert.True(ChecksumParser.TryParse(line, out var expected));
        Assert.Equal(HashAlgorithmId.Sha256, expected.AlgorithmHint!.Id);
        Assert.Equal("ubuntu.iso", expected.FileName);
    }

    [Fact]
    public void Parses_subresource_integrity()
    {
        Assert.True(ChecksumParser.TryParse("sha384-HT2E9NfWiuQ/w1PRai+hTyqW16NIoCGA/m8VQDUopfAtcz6YQjtsMmQd5uRbVDpW", out var sri));
        Assert.Equal(HashAlgorithmId.Sha384, sri.AlgorithmHint!.Id);
        Assert.Equal(Hasher.Hash(HashAlgorithmId.Sha384, "alert(1)"), sri.Bytes);
    }

    [Fact]
    public void Parses_oci_digest()
    {
        Assert.True(ChecksumParser.TryParse($"sha256:{HelloSha256}", out var oci));
        Assert.Equal(HashAlgorithmId.Sha256, oci.AlgorithmHint!.Id);
    }

    [Fact]
    public void Parses_powershell_get_filehash_rows()
    {
        Assert.True(ChecksumParser.TryParse($"SHA256          {HelloSha256.ToUpperInvariant()}       C:\\Downloads\\ubuntu.iso", out var row));
        Assert.Equal(HashAlgorithmId.Sha256, row.AlgorithmHint!.Id);
        Assert.Equal(Convert.FromHexString(HelloSha256), row.Bytes);
    }

    [Fact]
    public void Parses_certutil_output_with_spaced_bytes()
    {
        var spaced = string.Join(' ', Enumerable.Range(0, 32).Select(i => HelloSha256.Substring(i * 2, 2)));
        var output = $"SHA256 hash of ubuntu.iso:\n{spaced}\nCertUtil: -hashfile command completed successfully.";

        var entries = ChecksumParser.ParseAll(output);

        var entry = Assert.Single(entries);
        Assert.Equal(HashAlgorithmId.Sha256, entry.AlgorithmHint!.Id);
        Assert.Equal("ubuntu.iso", entry.FileName);
        Assert.Equal("CertUtil", entry.Notation);
    }

    [Fact]
    public void Selects_the_right_line_from_a_whole_sums_file()
    {
        var other = new string('a', 64);
        var sums = $"# release checksums\n{other}  ubuntu-desktop.iso\n{HelloSha256} *ubuntu-server.iso\n";

        var entries = ChecksumParser.ParseAll(sums);
        var chosen = ChecksumVerifier.SelectFor(entries, "UBUNTU-SERVER.ISO");

        Assert.Equal(2, entries.Count);
        Assert.Equal(Convert.FromHexString(HelloSha256), chosen!.Bytes);
        Assert.Null(ChecksumVerifier.SelectFor(entries, "missing.iso"));
    }

    [Fact]
    public void Verifies_match_by_length_when_no_algorithm_is_named()
    {
        ChecksumParser.TryParse(HelloSha256.ToUpperInvariant(), out var expected);
        var computed = new[]
        {
            new DigestResult(HashAlgorithms.Get(HashAlgorithmId.Md5), Hasher.Hash(HashAlgorithmId.Md5, "hello")),
            new DigestResult(HashAlgorithms.Get(HashAlgorithmId.Sha256), Hasher.Hash(HashAlgorithmId.Sha256, "hello")),
        };

        var outcome = ChecksumVerifier.Verify(expected!, computed);

        Assert.True(outcome.IsMatch);
        Assert.Equal(HashAlgorithmId.Sha256, outcome.MatchedDigest!.Algorithm.Id);
    }

    [Fact]
    public void Reports_mismatch_and_not_comparable()
    {
        ChecksumParser.TryParse(HelloSha256, out var expected);
        var sha256OfOther = new DigestResult(HashAlgorithms.Get(HashAlgorithmId.Sha256), Hasher.Hash(HashAlgorithmId.Sha256, "hullo"));
        var md5 = new DigestResult(HashAlgorithms.Get(HashAlgorithmId.Md5), Hasher.Hash(HashAlgorithmId.Md5, "hello"));

        Assert.Equal(VerificationStatus.Mismatch, ChecksumVerifier.Verify(expected!, [sha256OfOther]).Status);

        var notComparable = ChecksumVerifier.Verify(expected!, [md5]);
        Assert.Equal(VerificationStatus.NotComparable, notComparable.Status);
        Assert.Contains(notComparable.CompatibleAlgorithms, a => a.Id == HashAlgorithmId.Sha256);
    }

    [Fact]
    public void Unknown_named_algorithms_are_never_compared()
    {
        Assert.True(ChecksumParser.TryParse($"BLAKE2b (file) = {new string('0', 128)}", out var blake));
        Assert.True(blake.NamesUnknownAlgorithm);
        Assert.Empty(ChecksumVerifier.CompatibleAlgorithms(blake));
    }
}
