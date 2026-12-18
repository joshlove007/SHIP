using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>A saved query as the store keeps it.</summary>
/// <param name="OwnerSid">The SID of the admin who saved it. Personal queries are only visible to them.</param>
/// <param name="OwnerName">Their username, to show who saved a shared query.</param>
public sealed record SavedQueryRecord(
    Guid Id,
    string Name,
    string? Description,
    bool Shared,
    string OwnerSid,
    string OwnerName,
    DateTimeOffset Updated,
    AdminCustomQuery Definition);
