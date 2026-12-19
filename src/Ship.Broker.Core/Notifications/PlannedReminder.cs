namespace Ship.Broker.Core.Notifications;

/// <summary>One reminder a run will send.</summary>
/// <param name="Days">Whole days until the password expires when the run was planned (at least 1); each send works it out again.</param>
/// <param name="Threshold">The number of days from the policy it's sent for.</param>
/// <param name="Addresses">The addresses that haven't had it yet.</param>
public sealed record PlannedReminder(ExpiryCandidate Candidate, DateTimeOffset Expires, int Days, int Threshold, IReadOnlyList<string> Addresses);
