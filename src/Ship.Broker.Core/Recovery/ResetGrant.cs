namespace Ship.Broker.Core.Recovery;

/// <summary>A reset token the broker accepted: which account it is for, and the id that makes it single use.</summary>
public sealed record ResetGrant(string Sid, string TokenId, DateTimeOffset ExpiresAt);
