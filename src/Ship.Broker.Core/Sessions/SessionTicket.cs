namespace Ship.Broker.Core.Sessions;

/// <summary>What a valid session ticket says: who signed in, how, and when.</summary>
public sealed record SessionTicket(string Sid, string SamAccountName, string Method, DateTimeOffset IssuedAt, DateTimeOffset ExpiresAt);
