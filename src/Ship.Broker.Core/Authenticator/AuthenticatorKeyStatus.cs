namespace Ship.Broker.Core.Authenticator;

/// <summary>Where the key lives, for Settings: kept across restarts or not, and when it was created (null if not yet).</summary>
public sealed record AuthenticatorKeyStatus(bool Persistent, DateTimeOffset? CreatedAt);
