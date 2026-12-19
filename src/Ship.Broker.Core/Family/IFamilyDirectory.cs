using Ship.Broker.Core.Admin;

namespace Ship.Broker.Core.Family;

/// <summary>
/// The directory calls only family accounts need. Reading kids uses the broker's own rights (the same reads scheduled cleanup
/// makes, so <see cref="SearchAsync"/> and <see cref="ReadAsync"/> are the ones <see cref="Hygiene.ICleanupDirectory"/> has),
/// so parents need no read rights of their own and membership checks see everything. Changes a parent or admin makes go
/// through the admin console's directory calls as that person (S4U). The one change with the broker's own rights is
/// <see cref="SetDisabledAsync"/>, for bedtime, which the core only asks for inside <see cref="FamilyPolicy.KidOus"/>.
/// </summary>
public interface IFamilyDirectory
{
    /// <summary>False in direct LDAP mode, where nothing can run as the parent: family accounts aren't offered there.</summary>
    bool FamilyAvailable { get; }

    /// <summary>Up to <paramref name="maxEntries"/> entries matching <paramref name="ldapFilter"/> under each of <paramref name="baseDns"/>, with the broker's rights. DN values come back in extended form.</summary>
    Task<AdminEntryPage> SearchAsync(IReadOnlyList<string> baseDns, string ldapFilter, IReadOnlyList<string> attributes, int maxEntries, CancellationToken cancellationToken);

    /// <summary>One object by objectGUID with the broker's rights, or null when it's gone.</summary>
    Task<AdminEntry?> ReadAsync(Guid id, IReadOnlyList<string> attributes, CancellationToken cancellationToken);

    /// <summary>
    /// Sets or clears the disabled flag with the broker's rights, in one modify that removes exactly
    /// <paramref name="expectedUserAccountControl"/> and adds the new value, so a change made meanwhile is never undone
    /// (<see cref="AdminChangeOutcome.Conflict"/>).
    /// </summary>
    Task<AdminChangeOutcome> SetDisabledAsync(Guid id, long expectedUserAccountControl, bool disabled, CancellationToken cancellationToken);
}
