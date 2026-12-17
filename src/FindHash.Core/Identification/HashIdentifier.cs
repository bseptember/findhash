using System.Buffers.Binary;
using System.Buffers.Text;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using FindHash.Core.Hashing;
using FindHash.Core.Encryption;

namespace FindHash.Core.Identification;

public enum Likelihood
{
    High,
    Medium,
    Low,
}

/// <summary>One possible origin of an identified string.</summary>
/// <param name="Name">Algorithm or format name.</param>
/// <param name="Likelihood">How common this explanation is in practice.</param>
/// <param name="Description">What it is and where it is typically found.</param>
/// <param name="Algorithm">Set when FindHash can compute it, which enables plaintext matching.</param>
public sealed record HashCandidate(string Name, Likelihood Likelihood, string Description, HashAlgorithmId? Algorithm = null)
{
    public bool IsComputable => Algorithm is { } id && HashAlgorithms.Get(id).IsSupported;
}

/// <summary>What FindHash worked out about a string.</summary>
/// <param name="Input">The trimmed input.</param>
/// <param name="Kind">Headline, e.g. "Password hash (modular crypt format)".</param>
/// <param name="Summary">One line describing the shape of the input.</param>
/// <param name="Candidates">Possible origins, most likely first.</param>
/// <param name="Details">Parameters parsed out of the string (cost, salt size, iterations...).</param>
/// <param name="Digest">The raw digest bytes when the input is a bare digest; enables plaintext matching.</param>
public sealed record IdentificationResult(
    string Input,
    string Kind,
    string Summary,
    IReadOnlyList<HashCandidate> Candidates,
    IReadOnlyList<KeyValuePair<string, string>> Details,
    byte[]? Digest = null)
{
    public bool IsRecognized => Candidates.Count > 0;
}

/// <summary>
/// Recognizes raw digests (by length and encoding), password-hash formats (bcrypt, Argon2,
/// crypt(3), Django, Werkzeug, LDAP, ASP.NET Core Identity...), integrity strings (SRI, OCI)
/// and look-alikes that are not hashes at all (JWTs, UUIDs, FindHash tokens).
/// </summary>
public static partial class HashIdentifier
{
    private const string PasswordHashKind = "Password hash";

    private static readonly Dictionary<int, HashCandidate[]> s_byDigestLength = new()
    {
        [4] =
        [
            new("CRC-32", Likelihood.High, "Checksum used by ZIP, PNG, gzip and Ethernet.", HashAlgorithmId.Crc32),
            new("Adler-32", Likelihood.Low, "Checksum inside zlib streams."),
            new("FNV-1a (32-bit)", Likelihood.Low, "Simple hash-table hash."),
            new("XXH32", Likelihood.Low, "32-bit xxHash."),
        ],
        [8] =
        [
            new("XXH3-64", Likelihood.Medium, "Modern 64-bit xxHash (xxhsum -H3).", HashAlgorithmId.XxHash3),
            new("XXH64", Likelihood.Medium, "Classic 64-bit xxHash (xxhsum -H1)."),
            new("CRC-64", Likelihood.Low, "64-bit checksum used by XZ."),
            new("SipHash-2-4", Likelihood.Low, "Keyed hash that protects hash tables."),
            new("MySQL 3.x PASSWORD()", Likelihood.Low, "Legacy MySQL password hash; trivially breakable."),
        ],
        [16] =
        [
            new("MD5", Likelihood.High, "The most common 128-bit hash: broken, but still everywhere.", HashAlgorithmId.Md5),
            new("NTLM", Likelihood.Medium, "Windows password hash: unsalted MD4 of the UTF-16LE password."),
            new("XXH3-128", Likelihood.Low, "128-bit xxHash.", HashAlgorithmId.XxHash128),
            new("MD4", Likelihood.Low, "MD5's predecessor; broken since the 1990s."),
            new("RIPEMD-128", Likelihood.Low, "Rare 128-bit RIPEMD variant."),
        ],
        [20] =
        [
            new("SHA-1", Likelihood.High, "Deprecated 160-bit hash; Git commit and object IDs.", HashAlgorithmId.Sha1),
            new("RIPEMD-160", Likelihood.Medium, "Bitcoin's HASH160 (RIPEMD-160 of SHA-256) behind addresses."),
            new("Tiger-160", Likelihood.Low, "Tiger truncated to 160 bits."),
        ],
        [28] =
        [
            new("SHA-224", Likelihood.High, "SHA-256 variant truncated to 224 bits."),
            new("SHA3-224", Likelihood.Medium, "224-bit SHA-3."),
            new("SHA-512/224", Likelihood.Low, "SHA-512 truncated to 224 bits."),
        ],
        [32] =
        [
            new("SHA-256", Likelihood.High, "The workhorse: TLS, Bitcoin, package managers, download pages.", HashAlgorithmId.Sha256),
            new("SHA3-256", Likelihood.Medium, "256-bit SHA-3 (Keccak with FIPS 202 padding).", HashAlgorithmId.Sha3_256),
            new("BLAKE3 / BLAKE2s-256", Likelihood.Medium, "Fast modern hashes used by newer tools."),
            new("Keccak-256", Likelihood.Medium, "Ethereum's hash: original Keccak padding, so it differs from SHA3-256."),
            new("SHA-512/256", Likelihood.Low, "SHA-512 truncated to 256 bits."),
            new("Streebog-256", Likelihood.Low, "GOST R 34.11-2012, the Russian standard hash."),
        ],
        [48] =
        [
            new("SHA-384", Likelihood.High, "Truncated SHA-512; common in TLS and Subresource Integrity.", HashAlgorithmId.Sha384),
            new("SHA3-384", Likelihood.Medium, "384-bit SHA-3.", HashAlgorithmId.Sha3_384),
            new("BLAKE2b-384", Likelihood.Low, "BLAKE2b with a 384-bit output."),
        ],
        [64] =
        [
            new("SHA-512", Likelihood.High, "The largest SHA-2 digest.", HashAlgorithmId.Sha512),
            new("SHA3-512", Likelihood.Medium, "512-bit SHA-3.", HashAlgorithmId.Sha3_512),
            new("BLAKE2b-512", Likelihood.Medium, "BLAKE2b's default output (b2sum)."),
            new("Whirlpool", Likelihood.Low, "ISO-standard 512-bit hash."),
            new("Streebog-512", Likelihood.Low, "GOST R 34.11-2012, the Russian standard hash."),
        ],
    };

    public static IdentificationResult Identify(string? input)
    {
        var value = (input ?? string.Empty).Trim();
        if (value.Length == 0)
        {
            return new IdentificationResult(value, "Nothing to identify", "Paste a hash, checksum or token.", [], []);
        }

        return TryVaultToken(value)
            ?? TryJwt(value)
            ?? TryUuid(value)
            ?? TryPasswordHash(value)
            ?? TryIntegrityString(value)
            ?? TryAspNetIdentity(value)
            ?? TryRawDigest(value)
            ?? new IdentificationResult(
                value,
                "Unrecognized",
                $"{value.Length} characters that match no known hash, digest or token format.",
                [],
                []);
    }

    private static IdentificationResult? TryVaultToken(string value)
    {
        if (!value.StartsWith(Vault.TokenPrefix, StringComparison.Ordinal))
        {
            return null;
        }

        if (!Vault.TryInspect(value, out var info))
        {
            return new IdentificationResult(value, "FindHash token (damaged)", "Starts like a FindHash token but its header is malformed.", [], []);
        }

        return new IdentificationResult(
            value,
            "FindHash encrypted token",
            $"Authenticated ciphertext holding {info.PlaintextBytes:N0} bytes of encrypted data.",
            [new("FindHash vault token v1", Likelihood.High, "Encrypted, not hashed: anyone with the passphrase can open it again, in the app or with findhash decrypt.")],
            [
                new("Cipher", info.Cipher),
                new("Key derivation", $"{info.KeyDerivation}, {info.Iterations:N0} iterations"),
                new("Salt / nonce", $"{info.SaltBytes * 8}-bit random salt, {info.NonceBytes * 8}-bit random nonce"),
                new("Integrity", "128-bit GCM tag: any change makes decryption fail"),
            ]);
    }

    private static IdentificationResult? TryJwt(string value)
    {
        var match = JwtPattern().Match(value);
        if (!match.Success)
        {
            return null;
        }

        string? algorithm = null;
        string? type = null;
        try
        {
            using var header = JsonDocument.Parse(Base64Url.DecodeFromChars(match.Groups["header"].Value));
            if (header.RootElement.TryGetProperty("alg", out var alg))
            {
                algorithm = alg.GetString();
            }

            if (header.RootElement.TryGetProperty("typ", out var typ))
            {
                type = typ.GetString();
            }
        }
        catch (Exception ex) when (ex is FormatException or JsonException or InvalidOperationException)
        {
            return null;
        }

        var details = new List<KeyValuePair<string, string>> { new("Signature algorithm", algorithm ?? "unknown") };
        if (type is not null)
        {
            details.Add(new("Type", type));
        }

        var unsigned = string.Equals(algorithm, "none", StringComparison.OrdinalIgnoreCase);
        return new IdentificationResult(
            value,
            "JSON Web Token (not a hash)",
            "Three Base64Url segments: header, payload and signature.",
            [new("JWT", Likelihood.High, unsigned
                ? "Unsigned (alg \"none\"): anyone can forge it. The payload is only encoded, not encrypted."
                : "A signed token. The payload is only Base64-encoded: anyone can read it, nobody can alter it without the key.")],
            details);
    }

    private static IdentificationResult? TryUuid(string value)
    {
        var match = UuidPattern().Match(value);
        if (!match.Success)
        {
            return null;
        }

        var version = match.Groups["version"].Value;
        var (name, description) = version switch
        {
            "1" => ("UUID version 1", "Time-based: embeds a timestamp and usually the machine's MAC address."),
            "3" => ("UUID version 3", "Name-based: an MD5 hash of a namespace and a name, truncated into UUID form."),
            "4" => ("UUID version 4", "Random: 122 random bits. An identifier, not a hash."),
            "5" => ("UUID version 5", "Name-based: a SHA-1 hash of a namespace and a name, truncated into UUID form."),
            "6" => ("UUID version 6", "Time-ordered reshuffle of version 1."),
            "7" => ("UUID version 7", "Time-ordered: Unix-millisecond timestamp plus random bits. Ideal for database keys."),
            "8" => ("UUID version 8", "Custom, vendor-specific layout."),
            _ => ("UUID", "A 128-bit identifier."),
        };

        return new IdentificationResult(value, "UUID (identifier)", "32 hex digits in the 8-4-4-4-12 layout.", [new(name, Likelihood.High, description)], []);
    }

    private static IdentificationResult? TryPasswordHash(string value)
    {
        Match m;
        if ((m = Bcrypt().Match(value)).Success)
        {
            var cost = int.Parse(m.Groups["cost"].Value, CultureInfo.InvariantCulture);
            return PasswordHash(value, "bcrypt", "Adaptive, salted password hash (OpenBSD, PHP password_hash, Spring Security).",
                ("Variant", $"$2{m.Groups["variant"].Value}$"),
                ("Cost", cost <= 31 ? $"{cost} (2^{cost} = {1L << cost:N0} rounds)" : cost.ToString(CultureInfo.InvariantCulture)),
                ("Salt", "128 bits"));
        }

        if ((m = Argon2().Match(value)).Success)
        {
            var memoryKiB = long.Parse(m.Groups["m"].Value, CultureInfo.InvariantCulture);
            return PasswordHash(value, m.Groups["type"].Value switch
            {
                "argon2id" => "Argon2id",
                "argon2i" => "Argon2i",
                _ => "Argon2d",
            }, "Memory-hard winner of the Password Hashing Competition; Argon2id is OWASP's first choice.",
                ("Version", m.Groups["v"].Success ? m.Groups["v"].Value : "16 (implicit)"),
                ("Memory", FormatKibibytes(memoryKiB)),
                ("Iterations", m.Groups["t"].Value),
                ("Parallelism", m.Groups["p"].Value));
        }

        if (Yescrypt().IsMatch(value))
        {
            return PasswordHash(value, "yescrypt", "Default /etc/shadow hash on Debian 11+, Ubuntu 22.04+ and Fedora 35+.");
        }

        if (GostYescrypt().IsMatch(value))
        {
            return PasswordHash(value, "gost-yescrypt", "yescrypt wrapped with GOST R 34.11-2012 (Streebog).");
        }

        if ((m = ScryptPasslib().Match(value)).Success)
        {
            return PasswordHash(value, "scrypt", "Memory-hard password hash (passlib format).",
                ("CPU/memory cost", $"N = 2^{m.Groups["ln"].Value}"),
                ("Block size", m.Groups["r"].Value),
                ("Parallelism", m.Groups["p"].Value));
        }

        if ((m = ShaCrypt().Match(value)).Success)
        {
            var is512 = m.Groups["id"].Value == "6";
            return PasswordHash(value, is512 ? "SHA-512-crypt" : "SHA-256-crypt",
                is512 ? "Unix crypt(3) based on SHA-512; the /etc/shadow default before yescrypt."
                      : "Unix crypt(3) based on SHA-256.",
                ("Rounds", m.Groups["rounds"].Success ? int.Parse(m.Groups["rounds"].Value, CultureInfo.InvariantCulture).ToString("N0", CultureInfo.InvariantCulture) : "5,000 (default)"),
                ("Salt", $"{m.Groups["salt"].Value.Length} characters"));
        }

        if ((m = Md5Crypt().Match(value)).Success)
        {
            var apache = m.Groups["id"].Value == "apr1";
            return PasswordHash(value, apache ? "Apache APR1-MD5" : "MD5-crypt",
                apache ? "Apache .htpasswd format. Weak by modern standards."
                       : "Legacy Unix and Cisco 'type 5' hash. Weak by modern standards.",
                ("Rounds", "1,000"),
                ("Salt", $"{m.Groups["salt"].Value.Length} characters"));
        }

        if (Phpass().IsMatch(value))
        {
            return PasswordHash(value, "phpass", "Portable PHP password hash used by WordPress and phpBB (iterated MD5).");
        }

        if (Drupal7().IsMatch(value))
        {
            return PasswordHash(value, "Drupal 7", "Iterated, salted SHA-512 used by Drupal 7.");
        }

        if ((m = DjangoPbkdf2().Match(value)).Success)
        {
            return PasswordHash(value, $"Django PBKDF2-{m.Groups["hash"].Value.ToUpperInvariant()}", "Django's default password hasher.",
                ("Iterations", FormatInt(m.Groups["iter"].Value)));
        }

        if (DjangoArgon2().IsMatch(value))
        {
            return PasswordHash(value, "Django Argon2", "Django's Argon2PasswordHasher (argon2-cffi format).");
        }

        if (DjangoBcrypt().IsMatch(value))
        {
            return PasswordHash(value, "Django bcrypt", "Django's BCryptSHA256PasswordHasher / BCryptPasswordHasher.");
        }

        if ((m = Werkzeug().Match(value)).Success)
        {
            return PasswordHash(value, "Werkzeug (Flask)", "werkzeug.security.generate_password_hash output.",
                ("Method", m.Groups["method"].Value));
        }

        if ((m = PasslibPbkdf2().Match(value)).Success)
        {
            return PasswordHash(value, $"PBKDF2{m.Groups["hash"].Value.ToUpperInvariant()} (passlib)", "Python passlib's modular PBKDF2 format.",
                ("Iterations", FormatInt(m.Groups["iter"].Value)));
        }

        if ((m = Ldap().Match(value)).Success)
        {
            var scheme = m.Groups["scheme"].Value.ToUpperInvariant();
            return PasswordHash(value, $"LDAP {{{scheme}}}", scheme.StartsWith('S')
                ? "Salted LDAP password hash (OpenLDAP userPassword)."
                : "LDAP userPassword scheme.");
        }

        if (MySql41().IsMatch(value))
        {
            return PasswordHash(value, "MySQL 4.1+ PASSWORD()", "SHA-1 of SHA-1 of the password, unsalted (mysql_native_password).");
        }

        if (PostgresMd5().IsMatch(value))
        {
            return PasswordHash(value, "PostgreSQL MD5", "md5(password || username): PostgreSQL's legacy, unsalted-by-design scheme.");
        }

        if ((m = PostgresScram().Match(value)).Success)
        {
            return PasswordHash(value, "PostgreSQL SCRAM-SHA-256", "PostgreSQL 10+ default (RFC 7677).",
                ("Iterations", FormatInt(m.Groups["iter"].Value)));
        }

        if ((m = Cisco().Match(value)).Success)
        {
            return PasswordHash(value, m.Groups["type"].Value == "8" ? "Cisco type 8" : "Cisco type 9",
                m.Groups["type"].Value == "8" ? "PBKDF2-SHA256 with 20,000 iterations (Cisco IOS)." : "scrypt (Cisco IOS).");
        }

        if (NtCrypt().IsMatch(value))
        {
            return PasswordHash(value, "NTLM (crypt format)", "Windows NT hash in FreeBSD's $NT$ notation.");
        }

        return null;
    }

    private static IdentificationResult? TryIntegrityString(string value)
    {
        var sri = SubresourceIntegrity().Match(value);
        if (sri.Success && DigestText.TryDecode(sri.Groups["digest"].Value, out var sriBytes, out _)
            && HashAlgorithms.TryFind(sri.Groups["algo"].Value, out var sriAlgorithm)
            && sriBytes.Length == sriAlgorithm.DigestBytes)
        {
            return new IdentificationResult(
                value,
                "Subresource Integrity hash",
                $"{sriAlgorithm.Name} digest in Base64, as used in <script integrity=\"...\">.",
                [new($"SRI {sriAlgorithm.Name}", Likelihood.High, "Browsers refuse a CDN file whose hash differs.", sriAlgorithm.Id)],
                [new("Digest", $"{sriBytes.Length} bytes ({sriBytes.Length * 8} bits)")],
                sriBytes);
        }

        var oci = OciDigest().Match(value);
        if (oci.Success && HashAlgorithms.TryFind(oci.Groups["algo"].Value, out var ociAlgorithm)
            && oci.Groups["digest"].Value.Length == ociAlgorithm.DigestBytes * 2)
        {
            var bytes = Convert.FromHexString(oci.Groups["digest"].Value);
            return new IdentificationResult(
                value,
                "Content digest (OCI / Docker)",
                $"{ociAlgorithm.Name} of a container image, layer or blob.",
                [new($"OCI {ociAlgorithm.Name} digest", Likelihood.High, "Content-addressable ID: the hash of the exact bytes it names.", ociAlgorithm.Id)],
                [],
                bytes);
        }

        return null;
    }

    private static IdentificationResult? TryAspNetIdentity(string value)
    {
        // Pure hex is a raw digest; only real Base64 can be an Identity hash.
        if (value.Length < 16 || DigestText.IsHex(value) || !Base64Strict().IsMatch(value))
        {
            return null;
        }

        byte[] data;
        try
        {
            data = Convert.FromBase64String(value);
        }
        catch (FormatException)
        {
            return null;
        }

        if (data.Length >= 13 + 8 + 16 && data[0] == 0x01)
        {
            var prf = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(1));
            var iterations = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(5));
            var saltLength = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(9));
            var prfName = prf switch { 0 => "HMAC-SHA1", 1 => "HMAC-SHA256", 2 => "HMAC-SHA512", _ => null };
            if (prfName is not null && iterations is >= 1_000 and <= 100_000_000 && saltLength is >= 8 and <= 64
                && data.Length - 13 - (int)saltLength >= 16)
            {
                return PasswordHash(value, "ASP.NET Core Identity (v3)", "PasswordHasher<TUser> output: PBKDF2 with a random salt.",
                    ("PRF", prfName),
                    ("Iterations", iterations.ToString("N0", CultureInfo.InvariantCulture)),
                    ("Salt", $"{saltLength * 8} bits"),
                    ("Subkey", $"{(data.Length - 13 - saltLength) * 8} bits"));
            }
        }

        if (data.Length == 49 && data[0] == 0x00)
        {
            return PasswordHash(value, "ASP.NET Identity (v2)", "Legacy PasswordHasher format: PBKDF2-HMAC-SHA1, 1,000 iterations.",
                ("Salt", "128 bits"), ("Subkey", "256 bits"));
        }

        return null;
    }

    private static IdentificationResult? TryRawDigest(string value)
    {
        var candidate = value.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? value[2..] : value;
        if (!DigestText.TryDecode(candidate, out var bytes, out var encoding))
        {
            return null;
        }

        var shape = encoding == DigestEncoding.Hex
            ? $"{CountHexDigits(candidate)} hex characters = {bytes.Length} bytes ({bytes.Length * 8} bits)"
            : $"{(encoding == DigestEncoding.Base64Url ? "Base64Url" : "Base64")} text decoding to {bytes.Length} bytes ({bytes.Length * 8} bits)";

        if (!s_byDigestLength.TryGetValue(bytes.Length, out var candidates))
        {
            // Short base64-looking words ("hello") decode too; only report confident hex finds.
            return encoding == DigestEncoding.Hex
                ? new IdentificationResult(value, "Unrecognized digest length", $"{shape}. No common hash has this size: truncated or custom?", [], [], bytes)
                : null;
        }

        var details = new List<KeyValuePair<string, string>> { new("Encoding", encoding.ToString()) };
        if (encoding == DigestEncoding.Hex && candidate.Any(char.IsAsciiLetterUpper) && !candidate.Any(char.IsAsciiLetterLower))
        {
            details.Add(new("Case", "Upper-case hex (typical of Windows tools such as CertUtil and Get-FileHash)"));
        }

        return new IdentificationResult(value, "Raw digest", shape, candidates, details, bytes);
    }

    private static IdentificationResult PasswordHash(string value, string name, string description, params (string Key, string Value)[] details) =>
        new(value,
            PasswordHashKind,
            "Salted, deliberately slow hash meant for storing passwords.",
            [new(name, Likelihood.High, description)],
            [.. details.Select(d => new KeyValuePair<string, string>(d.Key, d.Value))]);

    private static int CountHexDigits(string value) => value.Count(char.IsAsciiHexDigit);

    private static string FormatInt(string digits) =>
        long.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out var n)
            ? n.ToString("N0", CultureInfo.InvariantCulture)
            : digits;

    private static string FormatKibibytes(long kib) => kib switch
    {
        >= 1024 * 1024 => $"{kib / (1024.0 * 1024):0.#} GiB",
        >= 1024 => $"{kib / 1024.0:0.#} MiB",
        _ => $"{kib} KiB",
    };

    [GeneratedRegex(@"^(?<header>eyJ[A-Za-z0-9_-]*)\.(?<payload>[A-Za-z0-9_-]+)\.(?<signature>[A-Za-z0-9_-]*)$")]
    private static partial Regex JwtPattern();

    [GeneratedRegex(@"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-(?<version>[0-9a-fA-F])[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$")]
    private static partial Regex UuidPattern();

    [GeneratedRegex(@"^\$2(?<variant>[abxy]?)\$(?<cost>\d{2})\$[./A-Za-z0-9]{53}$")]
    private static partial Regex Bcrypt();

    [GeneratedRegex(@"^\$(?<type>argon2(?:id|i|d))\$(?:v=(?<v>\d+)\$)?m=(?<m>\d+),t=(?<t>\d+),p=(?<p>\d+)\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$")]
    private static partial Regex Argon2();

    [GeneratedRegex(@"^\$y\$[./A-Za-z0-9]+\$[./A-Za-z0-9]*\$[./A-Za-z0-9]{43}$")]
    private static partial Regex Yescrypt();

    [GeneratedRegex(@"^\$gy\$[./A-Za-z0-9]+\$[./A-Za-z0-9]*\$[./A-Za-z0-9]{43}$")]
    private static partial Regex GostYescrypt();

    [GeneratedRegex(@"^\$scrypt\$ln=(?<ln>\d+),r=(?<r>\d+),p=(?<p>\d+)\$[^$]+\$[^$]+$")]
    private static partial Regex ScryptPasslib();

    [GeneratedRegex(@"^\$(?<id>[56])\$(?:rounds=(?<rounds>\d+)\$)?(?<salt>[^$]{0,16})\$(?:[./A-Za-z0-9]{86}|[./A-Za-z0-9]{43})$")]
    private static partial Regex ShaCrypt();

    [GeneratedRegex(@"^\$(?<id>1|apr1)\$(?<salt>[^$]{0,8})\$[./A-Za-z0-9]{22}$")]
    private static partial Regex Md5Crypt();

    [GeneratedRegex(@"^\$[PH]\$[./A-Za-z0-9]{31}$")]
    private static partial Regex Phpass();

    [GeneratedRegex(@"^\$S\$[./A-Za-z0-9]{52}$")]
    private static partial Regex Drupal7();

    [GeneratedRegex(@"^pbkdf2_(?<hash>sha256|sha1)\$(?<iter>\d+)\$[^$]+\$[A-Za-z0-9+/=]+$")]
    private static partial Regex DjangoPbkdf2();

    [GeneratedRegex(@"^argon2\$argon2(?:id|i)\$")]
    private static partial Regex DjangoArgon2();

    [GeneratedRegex(@"^bcrypt(?:_sha256)?\$\$2[abxy]?\$\d{2}\$")]
    private static partial Regex DjangoBcrypt();

    [GeneratedRegex(@"^(?<method>pbkdf2:sha(?:1|256|512)(?::\d+)?|scrypt:\d+:\d+:\d+)\$[^$]+\$[0-9a-f]+$")]
    private static partial Regex Werkzeug();

    [GeneratedRegex(@"^\$pbkdf2(?<hash>-sha256|-sha512)?\$(?<iter>\d+)\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+$")]
    private static partial Regex PasslibPbkdf2();

    [GeneratedRegex(@"^\{(?<scheme>SSHA512|SSHA256|SSHA|SHA512|SHA256|SHA|SMD5|MD5|CRYPT|PBKDF2(?:-SHA256|-SHA512)?|ARGON2)\}\S+$", RegexOptions.IgnoreCase)]
    private static partial Regex Ldap();

    [GeneratedRegex(@"^\*[0-9A-F]{40}$")]
    private static partial Regex MySql41();

    [GeneratedRegex(@"^md5[0-9a-f]{32}$")]
    private static partial Regex PostgresMd5();

    [GeneratedRegex(@"^SCRAM-SHA-256\$(?<iter>\d+):[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$")]
    private static partial Regex PostgresScram();

    [GeneratedRegex(@"^\$(?<type>[89])\$[./A-Za-z0-9]{14}\$[./A-Za-z0-9]{43}$")]
    private static partial Regex Cisco();

    [GeneratedRegex(@"^\$NT\$[0-9a-fA-F]{32}$")]
    private static partial Regex NtCrypt();

    [GeneratedRegex(@"^(?<algo>sha256|sha384|sha512)-(?<digest>[A-Za-z0-9+/]+={0,2})$", RegexOptions.IgnoreCase)]
    private static partial Regex SubresourceIntegrity();

    [GeneratedRegex(@"^(?<algo>sha256|sha384|sha512|sha1|md5):(?<digest>[0-9a-fA-F]+)$", RegexOptions.IgnoreCase)]
    private static partial Regex OciDigest();

    [GeneratedRegex(@"^[A-Za-z0-9+/]+={0,2}$")]
    private static partial Regex Base64Strict();
}
