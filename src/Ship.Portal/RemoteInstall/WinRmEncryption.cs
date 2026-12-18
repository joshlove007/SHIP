using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace Ship.Portal.RemoteInstall;

/// <summary>
/// WinRM's encrypted HTTP body (MS-WSMV 2.2.9.1): a two-part MIME message whose first part says how long the SOAP message is,
/// and whose second part holds the length of the signature, the signature and the encrypted message.
/// </summary>
internal static class WinRmEncryption
{
    public const string Protocol = "application/HTTP-SPNEGO-session-encrypted";
    public const string ContentType = $"multipart/encrypted;protocol=\"{Protocol}\";boundary=\"{Boundary}\"";
    private const string Boundary = "Encrypted Boundary";
    private const string OriginalType = "application/soap+xml;charset=UTF-8";
    private const int MaxSignatureLength = 1024;

    private static ReadOnlySpan<byte> PartStart => "--Encrypted Boundary\r\n"u8;

    private static ReadOnlySpan<byte> End => "--Encrypted Boundary--\r\n"u8;

    private static ReadOnlySpan<byte> OctetStream => "\tContent-Type: application/octet-stream\r\n"u8;

    public static bool IsEncrypted(string? contentType) =>
        contentType is not null && contentType.StartsWith("multipart/encrypted", StringComparison.OrdinalIgnoreCase) &&
        contentType.Contains(Protocol, StringComparison.OrdinalIgnoreCase);

    public static byte[] Encrypt(IWinRmAuthentication authentication, ReadOnlySpan<byte> message)
    {
        var sealedMessage = authentication.Wrap(message);
        var header = Encoding.ASCII.GetBytes(
            $"--{Boundary}\r\n\tContent-Type: {Protocol}\r\n\tOriginalContent: type={OriginalType};Length={message.Length.ToString(CultureInfo.InvariantCulture)}\r\n" +
            $"--{Boundary}\r\n\tContent-Type: application/octet-stream\r\n");
        using var body = new MemoryStream(header.Length + 4 + sealedMessage.Length + End.Length);
        body.Write(header);
        Span<byte> signatureLength = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(signatureLength, SignatureLength(sealedMessage.Length, message.Length));
        body.Write(signatureLength);
        body.Write(sealedMessage);
        body.Write(End);
        return body.ToArray();
    }

    /// <summary>Reads an encrypted body. Anything that isn't exactly the expected shape is refused.</summary>
    public static byte[] Decrypt(IWinRmAuthentication authentication, ReadOnlySpan<byte> body)
    {
        using var message = new MemoryStream();
        var rest = body;
        do
        {
            rest = Expect(rest, PartStart);
            var headerEnd = rest.IndexOf(PartStart);
            if (headerEnd < 0)
            {
                throw Malformed();
            }

            var length = OriginalLength(rest[..headerEnd]);
            rest = Expect(rest[headerEnd..], PartStart);
            rest = Expect(rest, OctetStream);
            if (rest.Length < 4)
            {
                throw Malformed();
            }

            var signatureLength = BinaryPrimitives.ReadInt32LittleEndian(rest);
            if (signatureLength is < 0 or > MaxSignatureLength || rest.Length - 4 - signatureLength < length)
            {
                throw Malformed();
            }

            // NTLM encrypts with a stream cipher: the encrypted message is exactly as long as the original.
            var sealedLength = signatureLength + length;
            var plain = authentication.Unwrap(rest.Slice(4, sealedLength));
            if (plain.Length != length)
            {
                throw Malformed();
            }

            message.Write(plain);
            rest = rest[(4 + sealedLength)..];
        }
        while (!rest.StartsWith(End));

        if (rest.Length != End.Length)
        {
            throw Malformed();
        }

        return message.ToArray();
    }

    // Wrap returns the signature followed by the encrypted message, which for NTLM is as long as the message.
    private static int SignatureLength(int sealedLength, int messageLength) =>
        sealedLength >= messageLength ? sealedLength - messageLength : throw new WinRmException(WinRmFailure.Protocol, "SHIP couldn't encrypt a message for the domain controller.");

    private static int OriginalLength(ReadOnlySpan<byte> headers)
    {
        foreach (var line in Encoding.ASCII.GetString(headers).Split("\r\n", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (!line.StartsWith("OriginalContent:", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            foreach (var parameter in line["OriginalContent:".Length..].Split(';', StringSplitOptions.TrimEntries))
            {
                if (parameter.StartsWith("Length=", StringComparison.OrdinalIgnoreCase) &&
                    int.TryParse(parameter.AsSpan("Length=".Length), NumberStyles.None, CultureInfo.InvariantCulture, out var length))
                {
                    return length;
                }
            }
        }

        throw Malformed();
    }

    private static ReadOnlySpan<byte> Expect(ReadOnlySpan<byte> data, ReadOnlySpan<byte> prefix) =>
        data.StartsWith(prefix) ? data[prefix.Length..] : throw Malformed();

    private static WinRmException Malformed() =>
        new(WinRmFailure.Protocol, "The domain controller sent an encrypted answer SHIP couldn't read.");
}
