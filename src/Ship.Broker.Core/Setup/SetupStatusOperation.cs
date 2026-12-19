using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Setup;

/// <summary>
/// <see cref="SetupOperations.Status"/>: whether policy.json names an admin group yet and, while it doesn't, whether the
/// signed-in user may choose one. Only that question is answered, and only for a valid session.
/// </summary>
public sealed class SetupStatusOperation(SessionResolver sessions, SetupAccess access) : IBrokerOperation
{
    public string Name => SetupOperations.Status;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (await sessions.ResolveSessionAsync(input, cancellationToken) is not { } resolved)
        {
            return SessionResolver.InvalidSession(request);
        }

        var recentUntil = access.AdminPolicy is { } policy ? resolved.Ticket.RecentSignInUntil(policy.ProtectedActionMaxSignInAge) : null;
        var state = access.Settings.AdminGroupState(out var problem);
        if (state == AdminGroupInPolicy.Written)
        {
            return BrokerResponse.Ok(request.Id, new SetupStatus(SetupAdminState.Set));
        }

        // Asked of the directory only while there's no admin group, so ordinary sign-ins never get here twice.
        var caller = await access.CheckCallerAsync(resolved.Account, null, cancellationToken);
        var administrator = caller?.Administrator == SetupAdministrator.Yes;
        if (state == AdminGroupInPolicy.Unknown)
        {
            // What's wrong with the file only goes to someone who could read it on the DC anyway.
            return BrokerResponse.Ok(request.Id, new SetupStatus(SetupAdminState.PolicyProblem, administrator ? problem : null));
        }

        return BrokerResponse.Ok(request.Id, caller?.Administrator switch
        {
            SetupAdministrator.Yes => new SetupStatus(SetupAdminState.Claimable, RecentSignInUntil: recentUntil,
                SuggestedGroup: await access.DomainAdminsGroupAsync(resolved.Account, cancellationToken)),
            SetupAdministrator.NotSupported => new SetupStatus(SetupAdminState.NotSupported),
            _ => new SetupStatus(SetupAdminState.NotDomainAdministrator),
        });
    }
}
