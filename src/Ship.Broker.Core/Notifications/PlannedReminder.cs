namespace Ship.Broker.Core.Notifications;

/// <summary>One reminder a run will send.</summary>
/// <param name="Days">Whole days until the password expires (at least 1).</param>
/// <param name="Threshold">The number of days from the policy it's sent for.</param>
public sealed record PlannedReminder(ExpiryCandidate Candidate, DateTimeOffset Expires, int Days, int Threshold, IReadOnlyList<string> Addresses);
