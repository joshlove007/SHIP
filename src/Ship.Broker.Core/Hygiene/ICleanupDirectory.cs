using Ship.Broker.Core.Admin;

namespace Ship.Broker.Core.Hygiene;

/// <summary>
/// The directory calls of scheduled cleanup runs. They run with nobody signed in, so they use the broker's own rights: that's
/// why the core narrows them to what the <c>Cleanup</c> policy spells out (the OUs to act in, setting the disabled flag or
/// moving into one OU) and checks every object again right before changing it. Nothing here decides; it never deletes.
/// </summary>
public interface ICleanupDirectory
{
    /// <summary>
    /// Up to <paramref name="maxEntries"/> entries matching <paramref name="ldapFilter"/> (built by the core) under each of
    /// <paramref name="baseDns"/> (the whole domain when empty), read a page at a time; <see cref="AdminEntryPage.More"/> when
    /// there were more. DN values come back in extended form.
    /// </summary>
    Task<AdminEntryPage> SearchAsync(IReadOnlyList<string> baseDns, string ldapFilter, IReadOnlyList<string> attributes, int maxEntries, CancellationToken cancellationToken);

    /// <summary>One object by objectGUID, or null when it's gone.</summary>
    Task<AdminEntry?> ReadAsync(Guid id, IReadOnlyList<string> attributes, CancellationToken cancellationToken);

    /// <summary>
    /// Sets the disabled flag in one modify that removes exactly <paramref name="expectedUserAccountControl"/> and adds it with the
    /// flag, so a change made meanwhile is never undone (<see cref="AdminChangeOutcome.Conflict"/>).
    /// </summary>
    Task<AdminChangeOutcome> DisableAsync(Guid id, long expectedUserAccountControl, CancellationToken cancellationToken);

    /// <summary>Moves the object into <paramref name="newParentDn"/> (an OU the core found), with <paramref name="newRdn"/> (its own name, escaped by the core).</summary>
    Task<AdminChangeOutcome> MoveAsync(Guid id, string newRdn, string newParentDn, CancellationToken cancellationToken);
}
