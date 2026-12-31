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

    public static string Register(string optionsJson, string origin, bool userVerified = true, bool backupEligible = false, string? challenge = null)
    {
        using var options = JsonDocument.Parse(optionsJson);
        var rpId = options.RootElement.GetProperty("rp").GetProperty("id").GetString()!;
        challenge ??= options.RootElement.GetProperty("challenge").GetString()!;
        var credentialId = RandomNumberGenerator.GetBytes(32);

        var clientData = JsonSerializer.SerializeToUtf8Bytes(new { type = "webauthn.create", challenge, origin, crossOrigin = false });

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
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
}
