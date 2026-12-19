using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Ship.Broker.Core.Authenticator;

namespace Ship.Broker.Core.PushChannels;

/// <summary>
/// Encrypts a confirmed destination for storage (AES-GCM, with a key derived from the broker's authenticator key) and ties
/// it to the account's SID. Wherever it is kept, nobody can read it without the broker, write one that SHIP would take as
/// confirmed, or copy someone else's onto their own account. Anything that doesn't open counts as no destination.
/// </summary>
public sealed class PushDestinationSeal(IAuthenticatorKey key)
{
    private const string Prefix = "SHIPPUSH1.";
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int MaxValueLength = 2048;

    private byte[] Key => field ??= HMACSHA256.HashData(key.Value.Span, "SHIP push destination v1"u8);

    public string Seal(string sid, PushDestination destination)
    {
        ArgumentException.ThrowIfNullOrEmpty(sid);
        ArgumentNullException.ThrowIfNull(destination);
        var plain = JsonSerializer.SerializeToUtf8Bytes(new Wire(destination.Kind.ToString(), destination.Address, destination.ConfirmedAt.ToUnixTimeSeconds(), destination.Endpoint));
        var sealedBytes = new byte[NonceSize + plain.Length + TagSize];
        var nonce = sealedBytes.AsSpan(0, NonceSize);
        RandomNumberGenerator.Fill(nonce);
        try
        {
            using var aes = new AesGcm(Key, TagSize);
            aes.Encrypt(nonce, plain, sealedBytes.AsSpan(NonceSize, plain.Length), sealedBytes.AsSpan(NonceSize + plain.Length), Associated(sid));
            return Prefix + Base64Url.EncodeToString(sealedBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    /// <summary>The destination sealed for <paramref name="sid"/>, or null when the value isn't one (another account's, changed, or another key's).</summary>
    public PushDestination? Open(string sid, string? value)
    {
        ArgumentException.ThrowIfNullOrEmpty(sid);
        if (value is null || value.Length > MaxValueLength || !value.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return null;
        }

        byte[] sealedBytes;
        try
        {
            sealedBytes = Base64Url.DecodeFromChars(value.AsSpan(Prefix.Length));
        }
        catch (FormatException)
        {
            return null;
        }

        if (sealedBytes.Length <= NonceSize + TagSize)
        {
            return null;
        }

        var length = sealedBytes.Length - NonceSize - TagSize;
        var plain = new byte[length];
        try
        {
            using var aes = new AesGcm(Key, TagSize);
            aes.Decrypt(sealedBytes.AsSpan(0, NonceSize), sealedBytes.AsSpan(NonceSize, length), sealedBytes.AsSpan(NonceSize + length), plain, Associated(sid));
            var wire = JsonSerializer.Deserialize<Wire>(plain);
            return wire is { K: { } kind, A: { } address } && PushDestinationRules.Kind(kind) is { } parsed &&
                PushDestinationRules.Normalize(parsed, address) is { } normalized
                ? new PushDestination(parsed, normalized, DateTimeOffset.FromUnixTimeSeconds(wire.T), wire.E)
                : null;
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException or ArgumentException)
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    private static byte[] Associated(string sid) => Encoding.UTF8.GetBytes("SHIP push destination v1\n" + sid.ToUpperInvariant());

    private sealed record Wire(string K, string A, long T, string? E);
}
