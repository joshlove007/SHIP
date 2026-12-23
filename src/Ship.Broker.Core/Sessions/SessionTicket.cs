namespace Ship.Broker.Core.Sessions;

/// <summary>What a valid session ticket says: who signed in, how, and when.</summary>
/// <param name="IssuedAt">When the broker issued the ticket.</param>
/// <param name="SignedInAt">
/// When the user last proved who they are: the same as <paramref name="IssuedAt"/> for a password, the token's
/// <c>auth_time</c> for Entra ID, and null when Entra didn't say.
/// </param>
/// <param name="Amr">
/// How, in order (<see cref="Ship.Channel.AuthenticationMethodReferences"/>): <c>pwd</c> for the first proof (a password, or
/// Entra ID), then <c>otp</c> for a code from the authenticator app (or a recovery code), and <c>mfa</c> last when a second
/// factor was proven (that code, or Entra's own MFA). Just <c>pwd</c> for an older (<c>t1.</c>) ticket, which didn't record it.
/// </param>
/// <param name="ObjectGuid">The account's objectGUID when it signed in; null when unknown (an older ticket, or the lookup didn't say).</param>
/// <param name="MfaAt">When the second factor was proven; null when none was (or Entra didn't say when).</param>
/// <param name="FinishedAt">
/// When a code from the authenticator app finished a sign-in whose first proof had just been made for it; null otherwise.
/// Only the ID token's <c>auth_time</c> and <c>max_age</c> go by it (<see cref="AuthTime"/>).
/// </param>
public sealed record SessionTicket(
    string Sid,
    string SamAccountName,
    string Method,
    DateTimeOffset IssuedAt,
    DateTimeOffset ExpiresAt,
    DateTimeOffset? SignedInAt,
    IReadOnlyList<string> Amr,
    Guid? ObjectGuid = null,
    DateTimeOffset? MfaAt = null,
    DateTimeOffset? FinishedAt = null)
{
    /// <summary>Whether a second factor was proven for this session.</summary>
    public bool HasMfa => Amr.Contains(Ship.Channel.AuthenticationMethodReferences.MultiFactor);

    /// <summary>
    /// When the whole sign-in finished, second step included, as apps are told it (<c>auth_time</c>). An old first proof (a
    /// Microsoft single sign-on) stays old whatever follows it, and an unknown one stays unknown. SHIP's own recent sign-in
    /// rules go by <see cref="SignedInAt"/>.
    /// </summary>
    public DateTimeOffset? AuthTime => SignedInAt is null ? null : FinishedAt ?? SignedInAt;

    /// <summary>
    /// Until when the session counts as a recent sign-in, for actions that need one: <see cref="SignedInAt"/> plus
    /// <paramref name="maxAge"/>. Null when it never does (an Entra sign-in without auth_time). Never <see cref="IssuedAt"/>:
    /// an Entra single sign-on issues a fresh ticket for a sign-in that may be days old.
    /// </summary>
    public DateTimeOffset? RecentSignInUntil(TimeSpan maxAge) => SignedInAt + maxAge;

    /// <summary>Whether the sign-in is recent enough at <paramref name="now"/> (see <see cref="RecentSignInUntil"/>).</summary>
    public bool IsRecentSignIn(TimeSpan maxAge, DateTimeOffset now) => RecentSignInUntil(maxAge) is { } until && now <= until;
}

/// <summary>A second factor a sign-in proved, for the ticket.</summary>
/// <param name="OneTimeCode">A code from the account's authenticator app (or a recovery code), as opposed to Entra's own MFA.</param>
/// <param name="ProvedAt">When it was proven; null when unknown (an Entra token without <c>auth_time</c>).</param>
public sealed record SecondFactorProof(bool OneTimeCode, DateTimeOffset? ProvedAt);
