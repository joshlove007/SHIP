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
/// <remarks>
/// <c>t2.</c> tickets also record how the user signed in (<see cref="SessionTicket.Amr"/>), the account's objectGUID and when
/// a second factor was proven. <c>t1.</c> tickets, issued before, are still read for one release, as "no second factor known,
/// objectGUID unknown". A ticket verifies with the current key or the one before the last rotation (<see cref="TicketKeys"/>).
/// </remarks>
public sealed class SessionTicketService(ITicketKey key, TimeProvider timeProvider)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromHours(8);
    private const string Prefix = "t2.";
    private const string PrefixV1 = "t1.";
    private const int MaxTicketLength = 4096;

    /// <summary>A ticket for someone who just proved who they are to the broker (a password), with no second factor.</summary>
    public (string Ticket, DateTimeOffset ExpiresAt, SessionTicket Session) Issue(DirectoryAccount account, string portalSessionId, string method) =>
        Issue(account, portalSessionId, method, timeProvider.GetUtcNow());

    /// <summary>
    /// A ticket for someone who proved who they are at <paramref name="signedInAt"/> (now for a password; Entra's
    /// <c>auth_time</c>, or null when that isn't known, which never counts as a recent sign-in).
    /// </summary>
    /// <param name="secondFactor">The second factor the sign-in proved, if any.</param>
    /// <param name="finishedAt">
    /// <see cref="SessionTicket.FinishedAt"/>. Never worked out here, so a ticket issued again carries what it had and its
    /// <c>auth_time</c> doesn't move.
    /// </param>
    public (string Ticket, DateTimeOffset ExpiresAt, SessionTicket Session) Issue(
        DirectoryAccount account, string portalSessionId, string method, DateTimeOffset? signedInAt, SecondFactorProof? secondFactor = null,
        DateTimeOffset? finishedAt = null)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentException.ThrowIfNullOrEmpty(portalSessionId);
        var keys = key.Keys;
        var now = timeProvider.GetUtcNow();
        var nowSeconds = now.ToUnixTimeSeconds();
        List<string> amr = [AuthenticationMethodReferences.Password];
        if (secondFactor is { OneTimeCode: true })
        {
            amr.Add(AuthenticationMethodReferences.OneTimePassword);
        }

        if (secondFactor is not null)
        {
            amr.Add(AuthenticationMethodReferences.MultiFactor);
        }

        var wire = new Wire(
            account.Sid,
            account.SamAccountName,
            method,
            nowSeconds,
            (now + Lifetime).ToUnixTimeSeconds(),
            Base64Url.EncodeToString(HashSession(portalSessionId)),
            signedInAt is { } at ? Math.Min(at.ToUnixTimeSeconds(), nowSeconds) : 0,
            amr,
            account.ObjectGuid,
            secondFactor?.ProvedAt is { } mfaAt ? Math.Min(mfaAt.ToUnixTimeSeconds(), nowSeconds) : null,
            finishedAt is { } done ? Math.Min(done.ToUnixTimeSeconds(), nowSeconds) : null);
        var body = Prefix + Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(wire, ChannelProtocol.JsonOptions));
        var ticket = body + "." + Base64Url.EncodeToString(Sign(keys.Current.Span, body));
        return (ticket, DateTimeOffset.FromUnixTimeSeconds(wire.Exp), ToSession(wire));
    }

    public SessionTicket? Validate(string? ticket, string? portalSessionId)
    {
        if (string.IsNullOrEmpty(ticket) || string.IsNullOrEmpty(portalSessionId) || ticket.Length > MaxTicketLength)
        {
            return null;
        }

        var prefix = ticket.StartsWith(Prefix, StringComparison.Ordinal) ? Prefix
            : ticket.StartsWith(PrefixV1, StringComparison.Ordinal) ? PrefixV1
            : null;
        var dot = ticket.LastIndexOf('.');
        if (prefix is null || dot <= prefix.Length)
        {
            return null;
        }

        var body = ticket[..dot];
        Wire? wire;
        try
        {
            var signature = Base64Url.DecodeFromChars(ticket.AsSpan(dot + 1));
            if (!key.Keys.Verifying.Any(candidate => CryptographicOperations.FixedTimeEquals(signature, Sign(candidate.Span, body))))
            {
                return null;
            }

            var payload = Base64Url.DecodeFromChars(body.AsSpan(prefix.Length));
            wire = prefix == Prefix
                ? JsonSerializer.Deserialize<Wire>(payload, ChannelProtocol.JsonOptions)
                : JsonSerializer.Deserialize<WireV1>(payload, ChannelProtocol.JsonOptions)?.ToWire();
            if (wire is null || wire.Amr is not [AuthenticationMethodReferences.Password, ..] ||
                !CryptographicOperations.FixedTimeEquals(Base64Url.DecodeFromChars(wire.Psh), HashSession(portalSessionId)))
            {
                return null;
            }
        }
        catch (Exception ex) when (ex is FormatException or JsonException or ArgumentException)
        {
            return null;
        }

        var now = timeProvider.GetUtcNow();
        var session = ToSession(wire);
        return session.ExpiresAt <= now || session.IssuedAt > now + ReplayGuard.AllowedClockSkew ? null : session;
    }

    private static SessionTicket ToSession(Wire wire) => new(
        wire.Sid,
        wire.Sam,
        wire.M,
        DateTimeOffset.FromUnixTimeSeconds(wire.Iat),
        DateTimeOffset.FromUnixTimeSeconds(wire.Exp),
        wire.At > 0 ? DateTimeOffset.FromUnixTimeSeconds(wire.At) : null,
        [.. wire.Amr],
        wire.Guid,
        wire.MfaAt is { } mfaAt && mfaAt > 0 ? DateTimeOffset.FromUnixTimeSeconds(mfaAt) : null,
        wire.Done is { } done && done > 0 ? DateTimeOffset.FromUnixTimeSeconds(done) : null);

    private static byte[] Sign(ReadOnlySpan<byte> key, string body) => HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(body));

    private static byte[] HashSession(string portalSessionId) => SHA256.HashData(Encoding.UTF8.GetBytes(portalSessionId));

    /// <param name="At">When the user signed in (Unix seconds); 0 when unknown.</param>
    /// <param name="Amr">How, in order (<see cref="AuthenticationMethodReferences"/>); always starts with <c>pwd</c>.</param>
    /// <param name="Guid">The account's objectGUID; absent when unknown.</param>
    /// <param name="MfaAt">When a second factor was proven (Unix seconds); absent when none was, or it isn't known when.</param>
    /// <param name="Done"><see cref="SessionTicket.FinishedAt"/> (Unix seconds); absent when it isn't set.</param>
    private sealed record Wire(string Sid, string Sam, string M, long Iat, long Exp, string Psh, long At, IReadOnlyList<string> Amr, Guid? Guid, long? MfaAt, long? Done = null);

    /// <summary>A <c>t1.</c> ticket: no second factor known, objectGUID unknown.</summary>
    private sealed record WireV1(string Sid, string Sam, string M, long Iat, long Exp, string Psh, long At)
    {
        public Wire ToWire() => new(Sid, Sam, M, Iat, Exp, Psh, At, [AuthenticationMethodReferences.Password], null, null);
    }
}
