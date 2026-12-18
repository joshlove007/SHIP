using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Ship.Channel;

namespace Ship.Broker.Core.Sessions;

/// <summary>
/// Issues and checks the tickets that prove a user signed in. The portal stores the ticket in its (encrypted) cookie but
/// can't create or alter one: tickets are HMAC-signed with a key only the broker holds, and are bound to the portal
/// session they were issued for.
/// </summary>
public sealed class SessionTicketService(ITicketKey key, TimeProvider timeProvider)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromHours(8);
    private const string Prefix = "t1.";
    private const int MaxTicketLength = 4096;

    /// <summary>A ticket for someone who just proved who they are to the broker (a password).</summary>
    public (string Ticket, DateTimeOffset ExpiresAt) Issue(DirectoryAccount account, string portalSessionId, string method) =>
        Issue(account, portalSessionId, method, timeProvider.GetUtcNow());

    /// <summary>
    /// A ticket for someone who proved who they are somewhere else (Entra ID) at <paramref name="signedInAt"/>; null when
    /// that isn't known, which never counts as a recent sign-in.
    /// </summary>
    public (string Ticket, DateTimeOffset ExpiresAt) Issue(DirectoryAccount account, string portalSessionId, string method, DateTimeOffset? signedInAt)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentException.ThrowIfNullOrEmpty(portalSessionId);
        var now = timeProvider.GetUtcNow();
        var wire = new Wire(
            account.Sid,
            account.SamAccountName,
            method,
            now.ToUnixTimeSeconds(),
            (now + Lifetime).ToUnixTimeSeconds(),
            Base64Url.EncodeToString(HashSession(portalSessionId)),
            signedInAt is { } at ? Math.Min(at.ToUnixTimeSeconds(), now.ToUnixTimeSeconds()) : 0);
        var body = Prefix + Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(wire, ChannelProtocol.JsonOptions));
        return (body + "." + Base64Url.EncodeToString(Sign(body)), DateTimeOffset.FromUnixTimeSeconds(wire.Exp));
    }

    public SessionTicket? Validate(string? ticket, string? portalSessionId)
    {
        if (string.IsNullOrEmpty(ticket) || string.IsNullOrEmpty(portalSessionId) || ticket.Length > MaxTicketLength ||
            !ticket.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return null;
        }

        var dot = ticket.LastIndexOf('.');
        if (dot <= Prefix.Length)
        {
            return null;
        }

        var body = ticket[..dot];
        Wire? wire;
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(Base64Url.DecodeFromChars(ticket.AsSpan(dot + 1)), Sign(body)))
            {
                return null;
            }

            wire = JsonSerializer.Deserialize<Wire>(Base64Url.DecodeFromChars(body.AsSpan(Prefix.Length)), ChannelProtocol.JsonOptions);
            if (wire is null || !CryptographicOperations.FixedTimeEquals(Base64Url.DecodeFromChars(wire.Psh), HashSession(portalSessionId)))
            {
                return null;
            }
        }
        catch (Exception ex) when (ex is FormatException or JsonException or ArgumentException)
        {
            return null;
        }

        var now = timeProvider.GetUtcNow();
        var issued = DateTimeOffset.FromUnixTimeSeconds(wire.Iat);
        var expires = DateTimeOffset.FromUnixTimeSeconds(wire.Exp);
        if (expires <= now || issued > now + ReplayGuard.AllowedClockSkew)
        {
            return null;
        }

        DateTimeOffset? signedInAt = wire.At > 0 ? DateTimeOffset.FromUnixTimeSeconds(wire.At) : null;
        return new SessionTicket(wire.Sid, wire.Sam, wire.M, issued, expires, signedInAt);
    }

    private byte[] Sign(string body) => HMACSHA256.HashData(key.Value.Span, Encoding.UTF8.GetBytes(body));

    private static byte[] HashSession(string portalSessionId) => SHA256.HashData(Encoding.UTF8.GetBytes(portalSessionId));

    /// <param name="At">When the user signed in (Unix seconds); 0 when unknown.</param>
    private sealed record Wire(string Sid, string Sam, string M, long Iat, long Exp, string Psh, long At);
}
