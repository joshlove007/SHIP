namespace Ship.Broker.Core.Profile;

/// <summary>Writes to a signed-in user's own directory entry. On a domain controller this is Active Directory.</summary>
public interface IProfileDirectory
{
    /// <summary>
    /// Replaces the given attributes on <paramref name="account"/>'s own object, in one modify so either all of them are
    /// written or none. The caller decides what may be written; this only performs it with the chosen rights.
    /// </summary>
    Task<DirectoryWriteOutcome> WriteOwnAttributesAsync(DirectoryAccount account, IReadOnlyList<AttributeChange> changes, WriteAs writeAs, CancellationToken cancellationToken);
}
