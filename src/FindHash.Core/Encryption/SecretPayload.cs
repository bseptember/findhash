using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace FindHash.Core.Encryption;

/// <summary>What a token carries: free text, or a record of labelled fields.</summary>
public abstract record SecretPayload;

public sealed record TextSecret(string Text) : SecretPayload;

/// <summary>Ordered labelled fields, such as Name / Email / Number. Labels may repeat.</summary>
public sealed record RecordSecret(IReadOnlyList<RecordField> Fields) : SecretPayload;

public sealed record RecordField(string Label, string Value);

/// <summary>
/// Serializes payloads as one type byte followed by UTF-8 text or a JSON array of fields. Unlike
/// the naive concatenation of v1, a record survives the round trip exactly: "ab" + "c" and
/// "a" + "bc" stay different.
/// </summary>
internal static class PayloadCodec
{
    private const byte TextType = 0x01;
    private const byte RecordType = 0x02;

    public static byte[] Encode(SecretPayload payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        byte type;
        byte[] body;
        switch (payload)
        {
            case TextSecret text:
                type = TextType;
                body = Encoding.UTF8.GetBytes(text.Text);
                break;
            case RecordSecret record:
                type = RecordType;
                body = JsonSerializer.SerializeToUtf8Bytes([.. record.Fields], PayloadJsonContext.Default.RecordFieldArray);
                break;
            default:
                throw new ArgumentException($"Unsupported payload {payload.GetType().Name}.", nameof(payload));
        }

        var result = new byte[body.Length + 1];
        result[0] = type;
        body.CopyTo(result, 1);
        return result;
    }

    public static SecretPayload Decode(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            throw new InvalidTokenException("The decrypted payload is empty.");
        }

        var body = data[1..];
        switch (data[0])
        {
            case TextType:
                return new TextSecret(Encoding.UTF8.GetString(body));
            case RecordType:
                try
                {
                    var fields = JsonSerializer.Deserialize(body, PayloadJsonContext.Default.RecordFieldArray)
                        ?? throw new InvalidTokenException("The decrypted record is empty.");
                    return new RecordSecret(fields);
                }
                catch (JsonException ex)
                {
                    throw new InvalidTokenException("The decrypted record is not valid JSON.", ex);
                }

            default:
                throw new InvalidTokenException($"Unknown payload type {data[0]}: made by a newer FindHash?");
        }
    }
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(RecordField[]))]
internal sealed partial class PayloadJsonContext : JsonSerializerContext
{
}
