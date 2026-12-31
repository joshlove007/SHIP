using Ship.Core.Directory;

namespace Ship.Broker.Core;

/// <summary>What the admin console refuses to do with the recorded app accounts OU and group.</summary>
public sealed class AppAccountGuard(AppAccountRecords records, IEnumerable<IAppAccountDirectory> directories)
{
    /// <summary>Whether the object is the recorded OU or group, which SHIP never renames or moves.</summary>
    public bool IsRecorded(Guid id)
    {
        var (_, ou, group) = records.Read();
        return id == ou || id == group;
    }

    public bool IsReadersGroup(Guid id) => records.Read().Group == id;

    /// <summary>The recorded OU's DN now, or null when none is recorded or it's gone.</summary>
    public async Task<string?> OuDnAsync(CancellationToken cancellationToken) =>
        records.Read().Ou is { } ou && directories.FirstOrDefault() is { } directory ? await directory.FindDnAsync(ou, cancellationToken) : null;

    /// <summary>
    /// Why <paramref name="memberDn"/> may not be added to the group <paramref name="group"/>, or null: only what's in the app
    /// accounts OU may join the readers group, so nobody stops being able to sign in by being put in it.
    /// </summary>
    public async Task<string?> JoinProblemAsync(Guid group, string memberDn, CancellationToken cancellationToken) =>
        !IsReadersGroup(group) || (await OuDnAsync(cancellationToken) is { } ouDn && LdapDn.IsWithin(memberDn, ouDn))
            ? null
            : AppAccounts.OutsideJoinMessage;
}
