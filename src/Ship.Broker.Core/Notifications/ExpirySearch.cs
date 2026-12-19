namespace Ship.Broker.Core.Notifications;

/// <param name="Ous">Distinguished names of the OUs to read, sub-OUs included (from the policy).</param>
/// <param name="Until">Passwords expiring later than this don't matter; the directory may skip reading more about them.</param>
/// <param name="WithGroups">Whether to read each account's groups (only when the policy limits reminders to groups).</param>
/// <param name="MaxScanned">The most entries read in all.</param>
public sealed record ExpirySearch(IReadOnlyList<string> Ous, DateTimeOffset Until, bool WithGroups, int MaxScanned);
