using System.Buffers.Binary;
using System.Buffers.Text;
using System.Text;
using FindHash.Core.Encryption;

namespace FindHash.Core.Tests;

public class VaultTests
{
    // The minimum keeps the suite fast; production tokens use 600,000.
    private const int FastIterations = Vault.MinIterations;

    [Fact]
    public void Text_round_trips()
    {
        var token = Vault.Encrypt("Ada · 0821234567"u8, "correct horse", FastIterations);

        Assert.StartsWith("fh1.", token, StringComparison.Ordinal);
        Assert.Equal("Ada · 0821234567", Encoding.UTF8.GetString(Vault.Decrypt(token, "correct horse")));
    }

    [Fact]
    public void Every_token_is_unique_thanks_to_random_salt_and_nonce()
    {
        var a = Vault.Encrypt("same"u8, "pw", FastIterations);
        var b = Vault.Encrypt("same"u8, "pw", FastIterations);
        Assert.NotEqual(a, b);
    }

    [Fact]
    public void Wrong_passphrase_fails_authentication()
    {
        var token = Vault.Encrypt("secret"u8, "right", FastIterations);
        Assert.Throws<DecryptionFailedException>(() => Vault.Decrypt(token, "wrong"));
    }

    [Fact]
    public void Flipping_any_bit_anywhere_is_detected()
    {
        var token = Vault.Encrypt("tamper-evident"u8, "pw", FastIterations);
        var data = Base64Url.DecodeFromChars(token.AsSpan(Vault.TokenPrefix.Length));

        // Every byte: header (version, kdf, iterations, salt, nonce), ciphertext and tag.
        for (var i = 0; i < data.Length; i++)
        {
            var tampered = (byte[])data.Clone();
            tampered[i] ^= 0x01;
            var forged = Vault.TokenPrefix + Base64Url.EncodeToString(tampered);

            Assert.ThrowsAny<VaultException>(() => Vault.Decrypt(forged, "pw"));
        }
    }

    [Theory]
    [InlineData("hello")]
    [InlineData("fh1.")]
    [InlineData("fh1.AAAA")]
    [InlineData("fh1.not*base64url")]
    public void Malformed_tokens_are_rejected_before_any_key_derivation(string token) =>
        Assert.Throws<InvalidTokenException>(() => Vault.Decrypt(token, "pw"));

    [Fact]
    public void Absurd_iteration_counts_are_refused_to_prevent_denial_of_service()
    {
        var token = Vault.Encrypt("x"u8, "pw", FastIterations);
        var data = Base64Url.DecodeFromChars(token.AsSpan(Vault.TokenPrefix.Length));
        BinaryPrimitives.WriteInt32BigEndian(data.AsSpan(2), int.MaxValue);
        var hostile = Vault.TokenPrefix + Base64Url.EncodeToString(data);

        var ex = Assert.Throws<InvalidTokenException>(() => Vault.Decrypt(hostile, "pw"));
        Assert.Contains("iteration", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Tokens_wrapped_across_lines_still_open()
    {
        var token = Vault.Encrypt("wrapped"u8, "pw", FastIterations);
        var wrapped = string.Join("\n  ", token.Chunk(20).Select(c => new string(c)));
        Assert.Equal("wrapped"u8.ToArray(), Vault.Decrypt(wrapped, "pw"));
    }

    [Fact]
    public void Passphrases_are_unicode_normalized()
    {
        const string composed = "caf\u00e9";
        const string decomposed = "cafe\u0301";
        var token = Vault.Encrypt("x"u8, composed, FastIterations);
        Assert.Equal("x"u8.ToArray(), Vault.Decrypt(token, decomposed));
    }

    [Fact]
    public void Records_round_trip_exactly()
    {
        RecordField[] fields =
        [
            new("Name", "Ada"),
            new("Email", "b@example.com"),
            new("Number", ""),
            new("Name", "Zoë 🔐"),
        ];

        var opened = Assert.IsType<RecordSecret>(Vault.Open(Vault.Seal(new RecordSecret(fields), "pw", FastIterations), "pw"));
        Assert.Equal(fields, opened.Fields);
    }

    [Fact]
    public void Records_never_merge_like_naive_concatenation_did()
    {
        var a = new RecordSecret([new("A", "ab"), new("B", "c")]);
        var b = new RecordSecret([new("A", "a"), new("B", "bc")]);

        var openedA = (RecordSecret)Vault.Open(Vault.Seal(a, "pw", FastIterations), "pw");
        var openedB = (RecordSecret)Vault.Open(Vault.Seal(b, "pw", FastIterations), "pw");

        Assert.NotEqual(openedA.Fields, openedB.Fields);
    }

    [Fact]
    public void Text_payloads_round_trip()
    {
        var opened = Vault.Open(Vault.Seal(new TextSecret("multi\nline ✓"), "pw", FastIterations), "pw");
        Assert.Equal(new TextSecret("multi\nline ✓"), opened);
    }

    [Fact]
    public void Header_can_be_inspected_without_the_passphrase()
    {
        var token = Vault.Encrypt(new byte[42], "pw", FastIterations);

        Assert.True(Vault.TryInspect(token, out var info));
        Assert.Equal(FastIterations, info.Iterations);
        Assert.Equal(42, info.PlaintextBytes);
        Assert.Equal("AES-256-GCM", info.Cipher);
        Assert.False(Vault.TryInspect("fh1.garbage", out _));
    }

    [Fact]
    public void Encryption_validates_its_inputs()
    {
        Assert.Equal(600_000, Vault.DefaultIterations);
        Assert.Throws<ArgumentException>(() => Vault.Encrypt("x"u8, ""));
        Assert.Throws<ArgumentOutOfRangeException>(() => Vault.Encrypt("x"u8, "pw", 1_000));
        Assert.Throws<ArgumentOutOfRangeException>(() => Vault.Encrypt("x"u8, "pw", Vault.MaxIterations + 1));
    }

    [Fact]
    public void Empty_plaintext_is_supported()
    {
        var token = Vault.Encrypt([], "pw", FastIterations);
        Assert.Empty(Vault.Decrypt(token, "pw"));
    }
}
