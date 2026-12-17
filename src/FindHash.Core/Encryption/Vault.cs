using System.Buffers.Binary;
using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;

namespace FindHash.Core.Encryption;

/// <summary>Base class for every failure to open a token.</summary>
public class VaultException : Exception
{
    public VaultException()
    {
    }

    public VaultException(string message)
        : base(message)
    {
    }

    public VaultException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>The text is not a well-formed FindHash token (truncated, mistyped or a different format).</summary>
public sealed class InvalidTokenException : VaultException
{
    public InvalidTokenException()
    {
    }

    public InvalidTokenException(string message)
        : base(message)
    {
    }

    public InvalidTokenException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>
/// The GCM authentication tag did not verify: the passphrase is wrong or the token was modified.
/// The two cases are deliberately indistinguishable.
/// </summary>
public sealed class DecryptionFailedException : VaultException
{
    public DecryptionFailedException()
        : base("Wrong passphrase, or the token has been tampered with.")
    {
    }

    public DecryptionFailedException(string message)
        : base(message)
    {
    }

    public DecryptionFailedException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>What a token's public header reveals, readable without the passphrase.</summary>
public sealed record VaultTokenInfo(int Version, int Iterations, int SaltBytes, int NonceBytes, int PlaintextBytes)
{
    public string Cipher => "AES-256-GCM";

    public string KeyDerivation => "PBKDF2-HMAC-SHA256";
}

/// <summary>
/// Passphrase-based authenticated encryption.
/// <para>
/// A token is <c>fh1.</c> followed by Base64Url of
/// <c>version(1) ‖ kdf(1) ‖ iterations(4, big-endian) ‖ salt(16) ‖ nonce(12) ‖ ciphertext ‖ tag(16)</c>.
/// The key is PBKDF2-HMAC-SHA256(passphrase, salt, iterations) with a fresh random salt and nonce
/// per token, and the whole header is bound as GCM associated data, so altering any byte, including
/// the iteration count, makes decryption fail.
/// </para>
/// </summary>
public static class Vault
{
    public const string TokenPrefix = "fh1.";

    /// <summary>OWASP's 2023 recommendation for PBKDF2-HMAC-SHA256.</summary>
    public const int DefaultIterations = 600_000;

    /// <summary>Tokens with fewer iterations are refused: too cheap to brute-force.</summary>
    public const int MinIterations = 100_000;

    /// <summary>Tokens with more iterations are refused, so a crafted token cannot hang the app.</summary>
    public const int MaxIterations = 10_000_000;

    private const byte FormatVersion = 1;
    private const byte KdfPbkdf2Sha256 = 1;
    private const int SaltSize = 16;
    private const int NonceSize = 12;
    private const int KeySize = 32;

    /// <summary>Bytes of authentication tag at the end of a decoded token.</summary>
    public const int TagSize = 16;

    /// <summary>Bytes before the ciphertext in a decoded token: version, KDF, iterations, salt, nonce.</summary>
    public const int HeaderSize = 2 + sizeof(int) + SaltSize + NonceSize;

    public static string Encrypt(ReadOnlySpan<byte> plaintext, string passphrase, int iterations = DefaultIterations)
    {
        ValidatePassphrase(passphrase);
        ArgumentOutOfRangeException.ThrowIfLessThan(iterations, MinIterations);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(iterations, MaxIterations);

        var token = new byte[HeaderSize + plaintext.Length + TagSize];
        var header = token.AsSpan(0, HeaderSize);
        header[0] = FormatVersion;
        header[1] = KdfPbkdf2Sha256;
        BinaryPrimitives.WriteInt32BigEndian(header[2..], iterations);
        var salt = header.Slice(6, SaltSize);
        var nonce = header.Slice(6 + SaltSize, NonceSize);
        RandomNumberGenerator.Fill(salt);
        RandomNumberGenerator.Fill(nonce);

        var key = DeriveKey(passphrase, salt, iterations);
        try
        {
            using var aes = new AesGcm(key, TagSize);
            aes.Encrypt(
                nonce,
                plaintext,
                token.AsSpan(HeaderSize, plaintext.Length),
                token.AsSpan(HeaderSize + plaintext.Length, TagSize),
                header);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }

        return TokenPrefix + Base64Url.EncodeToString(token);
    }

    /// <exception cref="InvalidTokenException">The token is malformed.</exception>
    /// <exception cref="DecryptionFailedException">Wrong passphrase or tampered token.</exception>
    public static byte[] Decrypt(string token, string passphrase)
    {
        ValidatePassphrase(passphrase);
        var data = Decode(token);
        var iterations = ReadHeader(data).Iterations;

        var header = data.AsSpan(0, HeaderSize);
        var ciphertextLength = data.Length - HeaderSize - TagSize;
        var plaintext = new byte[ciphertextLength];
        var key = DeriveKey(passphrase, header.Slice(6, SaltSize), iterations);
        try
        {
            using var aes = new AesGcm(key, TagSize);
            aes.Decrypt(
                header.Slice(6 + SaltSize, NonceSize),
                data.AsSpan(HeaderSize, ciphertextLength),
                data.AsSpan(HeaderSize + ciphertextLength, TagSize),
                plaintext,
                header);
            return plaintext;
        }
        catch (CryptographicException ex)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw new DecryptionFailedException("Wrong passphrase, or the token has been tampered with.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Encrypts a text or record payload.</summary>
    public static string Seal(SecretPayload payload, string passphrase, int iterations = DefaultIterations)
    {
        var bytes = PayloadCodec.Encode(payload);
        try
        {
            return Encrypt(bytes, passphrase, iterations);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>Decrypts a token produced by <see cref="Seal"/>.</summary>
    public static SecretPayload Open(string token, string passphrase)
    {
        var bytes = Decrypt(token, passphrase);
        try
        {
            return PayloadCodec.Decode(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>Reads a token's public header without the passphrase.</summary>
    public static bool TryInspect(string? token, [NotNullWhen(true)] out VaultTokenInfo? info)
    {
        info = null;
        if (token is null)
        {
            return false;
        }

        try
        {
            info = ReadHeader(Decode(token));
            return true;
        }
        catch (InvalidTokenException)
        {
            return false;
        }
    }

    /// <summary>True when the text looks like a FindHash token (prefix check only).</summary>
    public static bool LooksLikeToken(string? text) =>
        text is not null && text.TrimStart().StartsWith(TokenPrefix, StringComparison.Ordinal);

    private static byte[] Decode(string token)
    {
        ArgumentNullException.ThrowIfNull(token);

        // Tolerate tokens that were wrapped across lines by an email client or terminal.
        var compact = string.Concat(token.Where(c => !char.IsWhiteSpace(c)));
        if (!compact.StartsWith(TokenPrefix, StringComparison.Ordinal))
        {
            throw new InvalidTokenException($"Not a FindHash token: it should start with \"{TokenPrefix}\".");
        }

        byte[] data;
        try
        {
            data = Base64Url.DecodeFromChars(compact.AsSpan(TokenPrefix.Length));
        }
        catch (FormatException ex)
        {
            throw new InvalidTokenException("The token contains characters that are not Base64Url.", ex);
        }

        if (data.Length < HeaderSize + TagSize)
        {
            throw new InvalidTokenException("The token is too short: it may have been cut off when copied.");
        }

        return data;
    }

    private static VaultTokenInfo ReadHeader(byte[] data)
    {
        if (data[0] != FormatVersion)
        {
            throw new InvalidTokenException($"Unsupported token version {data[0]}.");
        }

        if (data[1] != KdfPbkdf2Sha256)
        {
            throw new InvalidTokenException($"Unsupported key-derivation function {data[1]}.");
        }

        var iterations = BinaryPrimitives.ReadInt32BigEndian(data.AsSpan(2));
        if (iterations is < MinIterations or > MaxIterations)
        {
            throw new InvalidTokenException($"Refusing an iteration count of {iterations:N0}: outside the safe range.");
        }

        return new VaultTokenInfo(FormatVersion, iterations, SaltSize, NonceSize, data.Length - HeaderSize - TagSize);
    }

    private static byte[] DeriveKey(string passphrase, ReadOnlySpan<byte> salt, int iterations)
    {
        // NFC normalization: "é" typed as one code point or as e + combining accent derives the same key.
        var passphraseBytes = Encoding.UTF8.GetBytes(passphrase.Normalize(NormalizationForm.FormC));
        try
        {
            return Rfc2898DeriveBytes.Pbkdf2(passphraseBytes, salt, iterations, HashAlgorithmName.SHA256, KeySize);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passphraseBytes);
        }
    }

    private static void ValidatePassphrase(string passphrase)
    {
        ArgumentNullException.ThrowIfNull(passphrase);
        if (passphrase.Length == 0)
        {
            throw new ArgumentException("A passphrase is required.", nameof(passphrase));
        }
    }
}
