namespace Ship.Broker.Core.History;

/// <summary>No activity log here (direct LDAP mode): the portal's own events go to its container log, which SHIP doesn't browse.</summary>
public sealed class UnavailableAuditLog : IAuditLogReader
{
    public bool IsAvailable => false;

    public Task<AuditLogRead> ReadAsync(AuditLogQuery query, CancellationToken cancellationToken) =>
        throw new InvalidOperationException("There is no activity log to read here.");
}
