using System.Text.Json.Nodes;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core;

/// <summary>
/// Records the app accounts OU and group by objectGUID. Only the top-level <c>SHIP Apps</c> OU and the group directly inside
/// it are ever taken, and a recorded object that still exists is never replaced.
/// </summary>
public sealed class AppAccountRegistrar(AppAccountRecords records, IEnumerable<IAppAccountDirectory> directories, SettingsService settings)
{
    /// <returns>What is recorded now; <c>Saved</c> is false when it couldn't be read or written.</returns>
    public async Task<(bool Saved, Guid? Ou, Guid? Group)> RecordAsync(CancellationToken cancellationToken)
    {
        var (readable, ou, group) = records.Read();
        if (!readable || directories.FirstOrDefault() is not { } directory)
        {
            return (false, null, null);
        }

        var newOu = ou is { } o && await directory.FindDnAsync(o, cancellationToken) is not null
            ? ou
            : await directory.FindOuAsync(cancellationToken) ?? ou;
        var newGroup = group is { } g && await directory.FindDnAsync(g, cancellationToken) is not null
            ? group
            : (newOu is { } parent ? await directory.FindGroupAsync(parent, cancellationToken) : null) ?? group;
        if (newOu == ou && newGroup == group)
        {
            return (true, ou, group);
        }

        var section = new JsonObject();
        if (newOu is { } savedOu)
        {
            section[nameof(AppAccountsPolicy.Ou)] = savedOu.ToString("D");
        }

        if (newGroup is { } savedGroup)
        {
            section[nameof(AppAccountsPolicy.Group)] = savedGroup.ToString("D");
        }

        return await settings.RecordAsync(AppAccountsPolicy.SectionName, section, cancellationToken)
            ? (true, newOu, newGroup)
            : (false, ou, group);
    }
}

/// <summary><see cref="AppAccountOperations.Record"/>, for "Connect an app": admins who signed in recently.</summary>
public sealed class AppAccountRecordOperation(AdminGate gate, AppAccountRegistrar registrar) : IDirectoryWriteOperation
{
    public string Name => AppAccountOperations.Record;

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

        if (!gate.HasRecentSignIn(admin))
        {
            return BrokerResponse.Fail(request.Id, AdminErrorCodes.ReauthenticationRequired, "Connecting an app needs a recent sign-in. Sign in again to continue.");
        }

        var (saved, ou, group) = await registrar.RecordAsync(cancellationToken);
        return saved
            ? BrokerResponse.Ok(request.Id, new AppAccountObjects(ou, group))
            : BrokerResponse.Fail(request.Id, BrokerErrorCodes.BrokerError,
                "The broker couldn't record which OU and group hold the app accounts, so nothing was made. Check policy.json and the broker's event log.");
    }
}
