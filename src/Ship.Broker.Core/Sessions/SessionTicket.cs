namespace Ship.Broker.Core.Sessions;

/// <summary>What a valid session ticket says: who signed in, how, and when.</summary>
/// <param name="IssuedAt">When the broker issued the ticket.</param>
/// <param name="SignedInAt">
/// When the user last proved who they are: the same as <paramref name="IssuedAt"/> for a password, the token's
/// <c>auth_time</c> for Entra ID, and null when Entra didn't say.
/// </param>
public sealed record SessionTicket(string Sid, string SamAccountName, string Method, DateTimeOffset IssuedAt, DateTimeOffset ExpiresAt, DateTimeOffset? SignedInAt);
