namespace Ship.Broker.Core;

/// <summary>Finds the app accounts OU and group with the broker's own rights (or direct LDAP's service account), for <see cref="AppAccountRecords"/>.</summary>
public interface IAppAccountDirectory
{
    /// <summary>The DN of the object with this objectGUID as it is now, or null when there's no such object.</summary>
    Task<string?> FindDnAsync(Guid id, CancellationToken cancellationToken);
}
