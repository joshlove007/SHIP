using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// SHIP's way of storing an authenticator: <c>shipotp1#</c> followed by JSON with the secret encrypted (AES-256-GCM) and the
/// recovery codes as HMAC-SHA256 hashes, both under keys derived from the broker's <see cref="IAuthenticatorKey"/> and bound
/// to the account's SID. Someone who can read the stored value (in a default AD, everyone can read an attribute that isn't
/// confidential) learns nothing they can use, and a value copied onto another account doesn't decrypt there.
/// </summary>
public static class ShipOtpFormat
{
    public const string Prefix = "shipotp1#";

    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int MaxValueLength = 16 * 1024;

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public static bool IsShipFormat(string? value) => value?.StartsWith(Prefix, StringComparison.Ordinal) == true;

    public static string Write(AuthenticatorRecord record, string sid, ReadOnlySpan<byte> key)
    {
        ArgumentNullException.ThrowIfNull(record);
        ArgumentException.ThrowIfNullOrEmpty(sid);
        var secretKey = DeriveKey(key, "SHIP authenticator secret v1");
        try
        {
            var nonce = RandomNumberGenerator.GetBytes(NonceSize);
            var sealedSecret = new byte[NonceSize + record.Secret.Length + TagSize];
            nonce.CopyTo(sealedSecret, 0);
            using (var aes = new AesGcm(secretKey, TagSize))
            {
                aes.Encrypt(nonce, record.Secret, sealedSecret.AsSpan(NonceSize, record.Secret.Length), sealedSecret.AsSpan(NonceSize + record.Secret.Length), Bound(sid));
            }

            var wire = new Wire(1, record.CreatedAt, Convert.ToBase64String(sealedSecret), [.. record.RecoveryCodes.Select(code => new WireCode(code.Hash, code.Used))]);
            return Prefix + JsonSerializer.Serialize(wire, Json);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secretKey);
        }
    }

    /// <exception cref="FormatException">The value isn't in this format or is damaged.</exception>
    /// <exception cref="CryptographicException">It doesn't decrypt with this key for this account.</exception>
    public static AuthenticatorRecord Read(string value, string sid, ReadOnlySpan<byte> key)
    {
        ArgumentException.ThrowIfNullOrEmpty(sid);
        if (!IsShipFormat(value) || value.Length > MaxValueLength)
        {
            throw new FormatException("This isn't an authenticator in SHIP's format.");
        }

        Wire? wire;
        try
        {
            wire = JsonSerializer.Deserialize<Wire>(value.AsSpan(Prefix.Length), Json);
        }
        catch (JsonException ex)
        {
            throw new FormatException("The stored authenticator is damaged.", ex);
        }

        if (wire is not { V: 1, Secret: { Length: > 0 } sealedText } || wire.Codes is null || wire.Codes.Any(code => code is not { H.Length: > 0 }))
        {
            throw new FormatException("The stored authenticator is damaged or from a newer version of SHIP.");
        }

        var sealedSecret = Convert.FromBase64String(sealedText);
        if (sealedSecret.Length <= NonceSize + TagSize)
        {
            throw new FormatException("The stored authenticator is damaged.");
        }

        var secret = new byte[sealedSecret.Length - NonceSize - TagSize];
        var secretKey = DeriveKey(key, "SHIP authenticator secret v1");
        try
        {
            using var aes = new AesGcm(secretKey, TagSize);
            aes.Decrypt(sealedSecret.AsSpan(0, NonceSize), sealedSecret.AsSpan(NonceSize, secret.Length), sealedSecret.AsSpan(NonceSize + secret.Length), secret, Bound(sid));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secretKey);
        }

        return new AuthenticatorRecord(secret, wire.Created, [.. wire.Codes.Select(code => new StoredRecoveryCode(code.H, code.U))], OtpFormat.Ship);
    }

    /// <summary>The stored form of a recovery code (normalized with <see cref="RecoveryCodeText.Normalize"/>) for one account.</summary>
    public static string HashRecoveryCode(string normalizedCode, string sid, ReadOnlySpan<byte> key)
    {
        var codeKey = DeriveKey(key, "SHIP authenticator recovery codes v1");
        try
        {
            return Convert.ToBase64String(HMACSHA256.HashData(codeKey, Encoding.UTF8.GetBytes(sid.ToUpperInvariant() + "\n" + normalizedCode)));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(codeKey);
        }
    }

    private static byte[] DeriveKey(ReadOnlySpan<byte> key, string purpose)
    {
        if (key.Length < 32)
        {
            throw new CryptographicException("The authenticator key is missing or too short.");
        }

        var output = new byte[32];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, key, output, [], Encoding.UTF8.GetBytes(purpose));
        return output;
    }

    private static byte[] Bound(string sid) => Encoding.UTF8.GetBytes("SHIP authenticator|" + sid.ToUpperInvariant());

    private sealed record Wire(int V, DateTimeOffset? Created, string? Secret, IReadOnlyList<WireCode>? Codes);

    private sealed record WireCode(string H, bool U);
}
