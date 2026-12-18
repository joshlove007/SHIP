namespace Ship.Broker.Core.Authenticator;

/// <summary>One recovery code, as a hash (never the code itself), and whether it has been used.</summary>
public sealed record StoredRecoveryCode(string Hash, bool Used);
