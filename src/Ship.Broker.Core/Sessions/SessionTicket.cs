namespace Ship.Broker.Core.Sessions;

/// <summary>What a valid session ticket says: who signed in, how, and when.</summary>
/// <param name="IssuedAt">When the broker issued the ticket.</param>
/// <param name="SignedInAt">
/// When the user last proved who they are: the same as <paramref name="IssuedAt"/> for a password, the token's
/// <c>auth_time</c> for Entra ID, and null when Entra didn't say.
/// </param>
public sealed record SessionTicket(string Sid, string SamAccountName, string Method, DateTimeOffset IssuedAt, DateTimeOffset ExpiresAt, DateTimeOffset? SignedInAt)
{
    /// <summary>
    /// Until when the session counts as a recent sign-in, for actions that need one: <see cref="SignedInAt"/> plus
    /// <paramref name="maxAge"/>. Null when it never does (an Entra sign-in without auth_time). Never <see cref="IssuedAt"/>:
    /// an Entra single sign-on issues a fresh ticket for a sign-in that may be days old.
    /// </summary>
    public DateTimeOffset? RecentSignInUntil(TimeSpan maxAge) => SignedInAt + maxAge;

    /// <summary>Whether the sign-in is recent enough at <paramref name="now"/> (see <see cref="RecentSignInUntil"/>).</summary>
    public bool IsRecentSignIn(TimeSpan maxAge, DateTimeOffset now) => RecentSignInUntil(maxAge) is { } until && now <= until;
}
