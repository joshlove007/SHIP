namespace Ship.Broker.Core.Recovery;

/// <summary>
/// The accounts whose recovery email attribute has an address (<see cref="IRecoveryDirectory.FindRecoveryAccountsByEmailAsync"/>).
/// <see cref="Truncated"/> says the directory had more entries than were asked for, counted before anything was left out
/// (such as the direct LDAP service account), so the list can't be taken as complete.
/// </summary>
public sealed record RecoveryEmailMatches(IReadOnlyList<RecoveryAccount> Accounts, bool Truncated);
