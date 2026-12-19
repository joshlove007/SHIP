using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Mail;

namespace Ship.Broker.Core.SecureAccount;

/// <summary>
/// Issues and checks "Wasn't me" links for security emails. A link carries a token only the broker can read or make
/// (AES-GCM under <see cref="ISecureLinkKey"/>): who it's for, when it was issued and when it expires. It names nobody
/// to whoever reads the link, works once (<see cref="SecureLinkUses"/>, which lets it repeat its success for a few minutes)
/// and only until it expires.
/// </summary>
public sealed partial class SecureAccountLinks(
    ISecureLinkKey key,
    SecureLinkUses uses,
    IOptionsMonitor<SecureAccountPolicy> policy,
    PortalAddress portalAddress,
    TimeProvider timeProvider,
    ILogger<SecureAccountLinks> logger)
{
    /// <summary>The portal page a link opens, relative to the portal's address.</summary>
    public const string PagePath = "secure-account";

    /// <summary>The query parameter that carries the token.</summary>
    public const string TokenParameter = "t";

    private const string Prefix = "w1.";
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private static readonly byte[] Purpose = "SHIP wasn't me link v1"u8.ToArray();
    private static readonly byte[] AssociatedData = "w1"u8.ToArray();
    private static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(5);

    /// <summary>
    /// The link to put in a security email about <paramref name="account"/>, or null when links are off, no portal address is
    /// set (<c>Notifications:PortalAddress</c>, see <see cref="PortalAddress"/>), the SecureAccount section can't be used, or
    /// the key isn't available (the email then goes out without one).
    /// </summary>
    public Uri? LinkFor(DirectoryAccount account)
    {
        ArgumentNullException.ThrowIfNull(account);
        if (policy.CurrentOrNull() is not { Enabled: true } current || portalAddress.Current is not { } portal)
        {
            return null;
        }

        try
        {
            return new Uri(portal, $"{PagePath}?{TokenParameter}={CreateToken(account, current.LinkLifetime)}");
        }
#pragma warning disable CA1031 // The link is an extra: whatever stops it (the key file, the platform), the email still goes out.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogNoLink(logger, ex, account.SamAccountName);
            return null;
        }
    }

    /// <summary>A token for <paramref name="account"/> that works for <paramref name="lifetime"/>.</summary>
    public string CreateToken(DirectoryAccount account, TimeSpan lifetime)
    {
        ArgumentNullException.ThrowIfNull(account);
        var now = timeProvider.GetUtcNow();
        var payload = new Payload(
            Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16)), account.Sid, account.SamAccountName,
            now.ToUnixTimeSeconds(), (now + lifetime).ToUnixTimeSeconds());
        var plain = JsonSerializer.SerializeToUtf8Bytes(payload);
        var sealedBytes = new byte[NonceSize + plain.Length + TagSize];
        RandomNumberGenerator.Fill(sealedBytes.AsSpan(0, NonceSize));
        WithCipher(aes => aes.Encrypt(sealedBytes.AsSpan(0, NonceSize), plain, sealedBytes.AsSpan(NonceSize, plain.Length), sealedBytes.AsSpan(NonceSize + plain.Length), AssociatedData));

        return Prefix + Base64Url.EncodeToString(sealedBytes);
    }

    /// <summary>
    /// Checks <paramref name="token"/> and uses it up. Null when it can't be used (<paramref name="reason"/> says why, for the
    /// event log only; callers answer every refusal the same way).
    /// </summary>
    public SecureLinkAccount? Redeem(string? token, out string reason)
    {
        if (policy.CurrentOrNull() is not { Enabled: true } current)
        {
            reason = "\"Wasn't me\" links are turned off, or their settings can't be used";
            return null;
        }

        if (Open(token) is not { } payload)
        {
            reason = "the link is damaged or wasn't made by this broker";
            return null;
        }

        var now = timeProvider.GetUtcNow();
        var issued = DateTimeOffset.FromUnixTimeSeconds(payload.IssuedAt);
        var expires = DateTimeOffset.FromUnixTimeSeconds(payload.ExpiresAt);
        // A lifetime shortened in Settings applies to links already sent too.
        if (issued > now + ClockSkew || now >= expires || now >= issued + current.LinkLifetime)
        {
            reason = "the link expired";
            return null;
        }

        if (!uses.TryUse(payload.Id, issued, expires, out var repeated))
        {
            reason = "the link was used already (or sent before the list of used links could last be read)";
            return null;
        }

        reason = string.Empty;
        return new SecureLinkAccount(payload.Sid, payload.Account, repeated);
    }

    private Payload? Open(string? token)
    {
        if (string.IsNullOrEmpty(token) || token.Length > Channel.SecureAccountRequest.MaxTokenLength || !token.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return null;
        }

        try
        {
            var sealedBytes = Base64Url.DecodeFromChars(token.AsSpan(Prefix.Length));
            if (sealedBytes.Length <= NonceSize + TagSize)
            {
                return null;
            }

            var plain = new byte[sealedBytes.Length - NonceSize - TagSize];
            WithCipher(aes => aes.Decrypt(sealedBytes.AsSpan(0, NonceSize), sealedBytes.AsSpan(NonceSize, plain.Length), sealedBytes.AsSpan(NonceSize + plain.Length), plain, AssociatedData));

            var payload = JsonSerializer.Deserialize<Payload>(plain);
            return payload is { Id.Length: 32, Sid.Length: > 0, Account.Length: > 0 } && payload.ExpiresAt > payload.IssuedAt ? payload : null;
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or JsonException or ArgumentException)
        {
            return null;
        }
    }

    private void WithCipher(Action<AesGcm> action)
    {
        var derived = new byte[32];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, key.Value.Span, derived, [], Purpose);
            using var aes = new AesGcm(derived, TagSize);
            action(aes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(derived);
        }
    }

    private sealed record Payload(
        [property: JsonPropertyName("i")] string Id,
        [property: JsonPropertyName("s")] string Sid,
        [property: JsonPropertyName("a")] string Account,
        [property: JsonPropertyName("t")] long IssuedAt,
        [property: JsonPropertyName("e")] long ExpiresAt);

    [LoggerMessage(EventId = 5206, Level = LogLevel.Warning, Message = "A security email to {Account} goes out without a \"Wasn't me\" link: the link couldn't be made (for example the link key can't be read).")]
    private static partial void LogNoLink(ILogger logger, Exception exception, string account);
}
