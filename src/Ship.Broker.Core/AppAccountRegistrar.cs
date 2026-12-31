using System.Text.Json.Nodes;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Settings;
using Ship.Channel;
using Ship.Core.Directory;

namespace Ship.Broker.Core;

/// <summary>
/// Records the app accounts OU and group by objectGUID, only when SHIP creates them: an OU or group that's already there is
/// never taken by its name, since everything inside it would stop being able to sign in.
/// </summary>
public sealed class AppAccountRegistrar(AppAccountRecords records, IEnumerable<IAppAccountDirectory> directories, SettingsService settings)
{
    /// <returns>What is recorded and still there; null when the record can't be read.</returns>
    public async Task<AppAccountObjects?> CurrentAsync(CancellationToken cancellationToken)
    {
        var (readable, ou, group) = records.Read();
        if (!readable || directories.FirstOrDefault() is not { } directory)
        {
            return null;
        }

        var ouGone = ou is { } o && await directory.FindDnAsync(o, cancellationToken) is null;
        var groupGone = group is { } g && await directory.FindDnAsync(g, cancellationToken) is null;
        return new AppAccountObjects(ouGone ? null : ou, groupGone ? null : group, ouGone, groupGone);
    }

    /// <summary>
    /// <see cref="CurrentAsync"/>, also saying whether there are app accounts that nothing on record refuses: a broker that was
    /// replaced, or direct LDAP mode after a broker, starts with an empty policy.
    /// </summary>
    public async Task<AppAccountObjects?> ReportAsync(CancellationToken cancellationToken) =>
        await CurrentAsync(cancellationToken) is not { } current ? null
        : current is { Ou: null, Group: null } ? current with { Unrecorded = await directories.First().AnyByNameAsync(cancellationToken) }
        : current;

    /// <summary>
    /// Records an object SHIP has just created, when it is the OU called <c>SHIP Apps</c> at the top of the domain or the group
    /// called <c>SHIP App Readers</c> directly inside the recorded OU, and none that still exists is recorded in its place.
    /// </summary>
    /// <param name="parentDn">The container it was created in.</param>
    /// <returns>False when it should have been recorded and couldn't be.</returns>
    public async Task<bool> RecordCreatedAsync(AdminNewObjectKind kind, string name, string parentDn, Guid id, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(parentDn);
        var isOu = kind == AdminNewObjectKind.OrganizationalUnit && string.Equals(name, AppAccounts.OuName, StringComparison.OrdinalIgnoreCase) &&
            parentDn.StartsWith("DC=", StringComparison.OrdinalIgnoreCase);
        var isGroup = kind == AdminNewObjectKind.Group && string.Equals(name, AppAccounts.GroupName, StringComparison.OrdinalIgnoreCase);
        if (!isOu && !isGroup)
        {
            return true;
        }

        if (await CurrentAsync(cancellationToken) is not { } current)
        {
            return false;
        }

        if (isGroup)
        {
            if (current.Ou is not { } recordedOu || await directories.First().FindDnAsync(recordedOu, cancellationToken) is not { } ouDn ||
                !LdapDn.AreEqual(ouDn, parentDn))
            {
                return true;
            }
        }

        if ((isOu ? current.Ou : current.Group) is not null)
        {
            return true;
        }

        // What's recorded stays, including one that's gone, until SHIP creates its replacement.
        var (_, ou, group) = records.Read();
        var section = new JsonObject();
        if ((isOu ? id : ou) is { } savedOu)
        {
            section[nameof(AppAccountsPolicy.Ou)] = savedOu.ToString("D");
        }

        if ((isGroup ? id : group) is { } savedGroup)
        {
            section[nameof(AppAccountsPolicy.Group)] = savedGroup.ToString("D");
        }

        return await settings.RecordAsync(AppAccountsPolicy.SectionName, section, cancellationToken);
    }
}

/// <summary><see cref="AppAccountOperations.Get"/>, for "Connect an app": admins.</summary>
public sealed class AppAccountGetOperation(AdminGate gate, AppAccountRegistrar registrar) : IBrokerOperation
{
    public string Name => AppAccountOperations.Get;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await gate.EnterAsync(request, input, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        return await registrar.ReportAsync(cancellationToken) is { } current
            ? BrokerResponse.Ok(request.Id, current)
            : BrokerResponse.Fail(request.Id, BrokerErrorCodes.BrokerError,
                "The broker can't read which OU and group hold the app accounts, so nothing was made. Check the AppAccounts section in policy.json.");
    }
}
