namespace Ship.Broker.Core.Recovery;

/// <summary>
/// What recovery needs to know about an account before deciding anything. <see cref="AdminCount"/> and
/// <see cref="GroupSids"/> (every group the account is in, directly or nested, including its primary group) let the
/// broker keep privileged accounts out of the anonymous flow. Null <see cref="GroupSids"/> means they couldn't be read,
/// and the account is then treated as protected.
/// </summary>
public sealed record RecoveryAccount(DirectoryAccount Account, string? RecoveryEmail, int AdminCount, IReadOnlyList<string>? GroupSids);
