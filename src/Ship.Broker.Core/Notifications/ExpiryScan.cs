namespace Ship.Broker.Core.Notifications;

/// <param name="Truncated">More entries were there than <see cref="ExpirySearch.MaxScanned"/>.</param>
public sealed record ExpiryScan(IReadOnlyList<ExpiryCandidate> Accounts, int Scanned, bool Truncated);
