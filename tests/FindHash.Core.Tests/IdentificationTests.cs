using System.Buffers.Binary;
using System.Text;
using FindHash.Core.Encryption;
using FindHash.Core.Hashing;
using FindHash.Core.Identification;

namespace FindHash.Core.Tests;

public class IdentificationTests
{
    [Theory]
    [InlineData("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", "SHA-256", 32)]
    [InlineData("5d41402abc4b2a76b9719d911017c592", "MD5", 16)]
    [InlineData("aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d", "SHA-1", 20)]
    [InlineData("LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=", "SHA-256", 32)]
    [InlineData("cbf43926", "CRC-32", 4)]
    public void Raw_digests_are_identified_by_length(string input, string expectedTop, int bytes)
    {
        var result = HashIdentifier.Identify(input);

        Assert.Equal("Raw digest", result.Kind);
        Assert.Equal(expectedTop, result.Candidates[0].Name);
        Assert.Equal(Likelihood.High, result.Candidates[0].Likelihood);
        Assert.Equal(bytes, result.Digest!.Length);
    }

    [Theory]
    [InlineData("$2b$12$raiAx/8B8LAh9QJi6fskb.OZoHg2s9T.qEqQXBOwC.fdPsXsepxVW", "bcrypt")]
    [InlineData("$argon2id$v=19$m=65536,t=3,p=4$35sTonQOgZDSes/53/tf6w$Jh7PGCzFonmAECJqu5gbEZnehkCLezomOxnOukv8zQQ", "Argon2id")]
    [InlineData("$6$rounds=656000$IBpkulEvzvBPt4g1$2YtNw8ltmWMmjpEXuBtRcdHqpD5/Ph9.cn6b6t7Z61aGOLaKvFp18gO6rDHzlcbvHMhEgHb2zBwkOGJaZ6Opa/", "SHA-512-crypt")]
    [InlineData("$y$j9T$Epbuhoanbi3mmKNfztrSN.$OWfIqvts6b9ERhLDQphZliTozIoDh/zmiRlax3skRE0", "yescrypt")]
    [InlineData("$1$9f7KEd/T$DSZtBbwBZ27l7Elx4E/rr1", "MD5-crypt")]
    [InlineData("$apr1$Nws24AJS$Jml5H5ULsteZFjcGV.eDU0", "Apache APR1-MD5")]
    [InlineData("pbkdf2_sha256$870000$zGLkiiRzXJ6Y$CyFeKKkiA2h/mnOQq8xNM8+qdQl9uV8DVFrVd/qU9oo=", "Django PBKDF2-SHA256")]
    [InlineData("pbkdf2:sha256:600000$ZdXm8w2EqQ1rT9pL$35084e116ca065dc545ad3856a957ff3cb2f1e2abfa6434eb0d5f558f6d342a4", "Werkzeug (Flask)")]
    [InlineData("$pbkdf2-sha256$29000$hhCidI7x/n/vvTfmHEMIgQ$GeKdoOAgAgW2l3Nf2bwigv/MObDblRCuqTbWE8ze0ZU", "PBKDF2-SHA256 (passlib)")]
    [InlineData("{SSHA}PtP5Tr5GpGKXV+s7K6ajbszz2c8ZI0RI", "LDAP {SSHA}")]
    [InlineData("*58815970BE77B3720276F63DB198B1FA42E5CC02", "MySQL 4.1+ PASSWORD()")]
    [InlineData("$P$Hb39SKkhk46bqUlu7BLirYkvSmQMcy.", "phpass")]
    public void Password_hash_formats_are_recognized(string input, string expected)
    {
        var result = HashIdentifier.Identify(input);
        Assert.Equal("Password hash", result.Kind);
        Assert.Equal(expected, result.Candidates[0].Name);
    }

    [Fact]
    public void Bcrypt_cost_and_argon2_memory_are_decoded()
    {
        var bcrypt = HashIdentifier.Identify("$2b$12$raiAx/8B8LAh9QJi6fskb.OZoHg2s9T.qEqQXBOwC.fdPsXsepxVW");
        Assert.Contains(bcrypt.Details, d => d.Key == "Cost" && d.Value.StartsWith("12 (2^12 = 4,096", StringComparison.Ordinal));

        var argon = HashIdentifier.Identify("$argon2id$v=19$m=65536,t=3,p=4$35sTonQOgZDSes/53/tf6w$Jh7PGCzFonmAECJqu5gbEZnehkCLezomOxnOukv8zQQ");
        Assert.Contains(argon.Details, d => d.Key == "Memory" && d.Value == "64 MiB");
    }

    [Fact]
    public void Aspnet_core_identity_v3_hashes_are_decoded()
    {
        var data = new byte[13 + 16 + 32];
        data[0] = 0x01;
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(1), 2);       // HMAC-SHA512
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(5), 100_000); // iterations
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(9), 16);      // salt length
        new Random(42).NextBytes(data.AsSpan(13));

        var result = HashIdentifier.Identify(Convert.ToBase64String(data));

        Assert.Equal("ASP.NET Core Identity (v3)", result.Candidates[0].Name);
        Assert.Contains(result.Details, d => d.Key == "PRF" && d.Value == "HMAC-SHA512");
        Assert.Contains(result.Details, d => d.Key == "Iterations" && d.Value == "100,000");
    }

    [Fact]
    public void Jwts_are_flagged_as_not_hashes()
    {
        const string jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        var result = HashIdentifier.Identify(jwt);
        Assert.Equal("JSON Web Token (not a hash)", result.Kind);
        Assert.Contains(result.Details, d => d.Value == "HS256");
    }

    [Theory]
    [InlineData("f47ac10b-58cc-4372-a567-0e02b2c3d479", "UUID version 4")]
    [InlineData("01890a5d-ac96-774b-bcce-b302099a8057", "UUID version 7")]
    [InlineData("886313e1-3b8a-5372-9b90-0c9aee199e5d", "UUID version 5")]
    public void Uuids_report_their_version(string uuid, string expected) =>
        Assert.Equal(expected, HashIdentifier.Identify(uuid).Candidates[0].Name);

    [Fact]
    public void Integrity_strings_expose_their_digest()
    {
        var sri = HashIdentifier.Identify("sha384-HT2E9NfWiuQ/w1PRai+hTyqW16NIoCGA/m8VQDUopfAtcz6YQjtsMmQd5uRbVDpW");
        Assert.Equal("Subresource Integrity hash", sri.Kind);
        Assert.Equal(Hasher.Hash(HashAlgorithmId.Sha384, "alert(1)"), sri.Digest);

        var oci = HashIdentifier.Identify("sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
        Assert.Equal("Content digest (OCI / Docker)", oci.Kind);
    }

    [Fact]
    public void FindHash_tokens_are_inspected_without_the_passphrase()
    {
        var token = Vault.Encrypt("secret"u8, "correct horse", Vault.MinIterations);
        var result = HashIdentifier.Identify(token);

        Assert.Equal("FindHash encrypted token", result.Kind);
        Assert.Contains(result.Details, d => d.Key == "Cipher" && d.Value == "AES-256-GCM");
    }

    [Theory]
    [InlineData("hello world")]
    [InlineData("password")]
    [InlineData("")]
    public void Non_hashes_are_not_misidentified(string input) =>
        Assert.False(HashIdentifier.Identify(input).IsRecognized);

    [Fact]
    public void Unusual_hex_lengths_are_reported_honestly()
    {
        var result = HashIdentifier.Identify("0123456789abcdef0123");
        Assert.Equal("Unrecognized digest length", result.Kind);
        Assert.Empty(result.Candidates);
    }

    [Fact]
    public void Recipe_finder_spots_the_echo_newline()
    {
        var target = Convert.FromHexString("5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03");

        var match = Assert.Single(RecipeFinder.Find(target, "hello"));

        Assert.Equal("SHA-256(text + \"\\n\")", match.Recipe);
        Assert.Contains(match.Hints, h => h.Contains("echo -n", StringComparison.Ordinal));
    }

    [Fact]
    public void Recipe_finder_spots_utf16_and_email_normalization()
    {
        var utf16 = Hasher.Hash(HashAlgorithmId.Md5, Encoding.Unicode.GetBytes("Password"));
        Assert.Contains(RecipeFinder.Find(utf16, "Password"), m => m.Recipe == "MD5(utf16le(text))");

        var normalized = Hasher.Hash(HashAlgorithmId.Sha256, "jane.doe@example.com");
        Assert.Contains(RecipeFinder.Find(normalized, "  Jane.Doe@Example.com "), m => m.Recipe == "SHA-256(lower(trim(text)))");
    }

    [Fact]
    public void Recipe_finder_tries_the_hmac_key()
    {
        var target = Convert.FromHexString("7c293a96ad2cb35cea33598aad36943a0b20c1862acfd968a5ab03d0ffeb7760");
        var match = Assert.Single(RecipeFinder.Find(target, "0821234567", "pepper"));
        Assert.True(match.Keyed);
        Assert.Equal("HMAC-SHA-256(key, text)", match.Recipe);
    }

    [Fact]
    public void Exact_matches_carry_no_hints_and_misses_return_nothing()
    {
        var exact = Assert.Single(RecipeFinder.Find(Hasher.Hash(HashAlgorithmId.Sha256, "hello"), "hello"));
        Assert.True(exact.IsExact);
        Assert.Equal("SHA-256(text)", exact.Recipe);

        Assert.Empty(RecipeFinder.Find(Hasher.Hash(HashAlgorithmId.Sha256, "hello"), "goodbye"));
    }
}
