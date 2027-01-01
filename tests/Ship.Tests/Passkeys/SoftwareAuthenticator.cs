using System.Buffers.Binary;
using System.Buffers.Text;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Ship.Tests.Passkeys;

/// <summary>Answers a WebAuthn registration the way a browser and authenticator would, with a new ES256 key and no attestation.</summary>
internal static class SoftwareAuthenticator
{
    private static readonly string[] Transports = ["internal"];

    public static string Register(string optionsJson, string origin, bool userVerified = true, bool backupEligible = false, string? challenge = null, byte[]? credentialId = null) =>
        Register(optionsJson, origin, out var credential, userVerified, backupEligible, challenge, credentialId).Also(credential.Dispose);

    /// <summary>Registers, keeping the key so the test can sign in with it (<see cref="SoftwareCredential.Assert"/>).</summary>
    public static string Register(
        string optionsJson, string origin, out SoftwareCredential credential, bool userVerified = true, bool backupEligible = false, string? challenge = null,
        byte[]? credentialId = null)
    {
        using var options = JsonDocument.Parse(optionsJson);
        var rpId = options.RootElement.GetProperty("rp").GetProperty("id").GetString()!;
        challenge ??= options.RootElement.GetProperty("challenge").GetString()!;
        credentialId ??= RandomNumberGenerator.GetBytes(32);

        var clientData = JsonSerializer.SerializeToUtf8Bytes(new { type = "webauthn.create", challenge, origin, crossOrigin = false });

        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        credential = new SoftwareCredential(credentialId, key, rpId, backupEligible,
            Convert.FromBase64String(PadBase64(options.RootElement.GetProperty("user").GetProperty("id").GetString()!)));
        var point = key.ExportParameters(false).Q;
        var cose = new CborWriter(CborConformanceMode.Ctap2Canonical);
        cose.WriteStartMap(5);
        cose.WriteInt32(1);
        cose.WriteInt32(2);
        cose.WriteInt32(3);
        cose.WriteInt32(-7);
        cose.WriteInt32(-1);
        cose.WriteInt32(1);
        cose.WriteInt32(-2);
        cose.WriteByteString(point.X!);
        cose.WriteInt32(-3);
        cose.WriteByteString(point.Y!);
        cose.WriteEndMap();

        // User present, user verified, backup eligible, attested credential data.
        var flags = (byte)(0x01 | (userVerified ? 0x04 : 0) | (backupEligible ? 0x08 : 0) | 0x40);
        var length = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(length, (ushort)credentialId.Length);
        byte[] authenticatorData =
        [
            .. SHA256.HashData(Encoding.UTF8.GetBytes(rpId)), flags, 0, 0, 0, 0, .. new byte[16], .. length, .. credentialId, .. cose.Encode(),
        ];

        var attestation = new CborWriter(CborConformanceMode.Ctap2Canonical);
        attestation.WriteStartMap(3);
        attestation.WriteTextString("fmt");
        attestation.WriteTextString("none");
        attestation.WriteTextString("attStmt");
        attestation.WriteStartMap(0);
        attestation.WriteEndMap();
        attestation.WriteTextString("authData");
        attestation.WriteByteString(authenticatorData);
        attestation.WriteEndMap();

        var id = Base64Url.EncodeToString(credentialId);
        return JsonSerializer.Serialize(new
        {
            id,
            rawId = id,
            type = "public-key",
            response = new
            {
                attestationObject = Base64Url.EncodeToString(attestation.Encode()),
                clientDataJSON = Base64Url.EncodeToString(clientData),
                transports = Transports,
            },
            clientExtensionResults = new { },
        });
    }

    private static string PadBase64(string base64Url)
    {
        var base64 = base64Url.Replace('-', '+').Replace('_', '/');
        return base64.PadRight(base64.Length + ((4 - (base64.Length % 4)) % 4), '=');
    }

    private static T Also<T>(this T value, Action then)
    {
        then();
        return value;
    }
}

/// <summary>A passkey the test made, which can answer sign-ins the way an authenticator would.</summary>
internal sealed class SoftwareCredential(byte[] id, ECDsa key, string rpId, bool backupEligible, byte[] userHandle) : IDisposable
{
    public string Id => Base64Url.EncodeToString(id);

    public byte[] UserHandle => userHandle;

    public uint Counter { get; set; }

    /// <param name="userHandleOverride">Another user handle to send, or empty for none.</param>
    public string Assert(string optionsJson, string origin, bool userVerified = true, byte[]? userHandleOverride = null, string? challenge = null)
    {
        using var options = JsonDocument.Parse(optionsJson);
        challenge ??= options.RootElement.GetProperty("challenge").GetString()!;
        var clientData = JsonSerializer.SerializeToUtf8Bytes(new { type = "webauthn.get", challenge, origin, crossOrigin = false });
        var flags = (byte)(0x01 | (userVerified ? 0x04 : 0) | (backupEligible ? 0x08 : 0));
        var count = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(count, Counter);
        byte[] authenticatorData = [.. SHA256.HashData(Encoding.UTF8.GetBytes(rpId)), flags, .. count];
        var signature = key.SignData([.. authenticatorData, .. SHA256.HashData(clientData)], HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        var handle = userHandleOverride ?? userHandle;
        return JsonSerializer.Serialize(new
        {
            id = Id,
            rawId = Id,
            type = "public-key",
            response = new
            {
                authenticatorData = Base64Url.EncodeToString(authenticatorData),
                clientDataJSON = Base64Url.EncodeToString(clientData),
                signature = Base64Url.EncodeToString(signature),
                userHandle = handle.Length == 0 ? null : Base64Url.EncodeToString(handle),
            },
            clientExtensionResults = new { },
        });
    }

    public void Dispose() => key.Dispose();
}
