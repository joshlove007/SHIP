using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Family;

/// <summary>
/// <see cref="FamilyOperations.EndExtension"/>: takes an extension back now, as the parent or admin (S4U). Refused, like more
/// time, while the account's hours were changed outside SHIP, so hours set in ADUC are never written over.
/// </summary>
public sealed class FamilyEndExtensionOperation(FamilyActions actions) : IDirectoryWriteOperation
{
    public string Name => FamilyOperations.EndExtension;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<FamilyKidRequest>(request, out var input))
        {
            return Task.FromResult(BrokerRequests.InvalidRequest(request));
        }

        return actions.RunAsync(request, input.Session, input.Kid, input.AsAdmin, "end the extra time", needsRecentSignIn: false, async (change, ct) =>
        {
            var (kid, known, now) = (change.Kid, change.KidState, change.Now);
            if (known.ExtensionUntil is null)
            {
                return (null, " (there was none)");
            }

            var before = change.State.ToJson();
            (known.ExtensionFrom, known.ExtensionUntil, known.ExtendedBy) = (null, null, null);
            var desired = FamilyHours.Desired(known, change.Policy, change.Zone, now, out var managed);
            if (!managed)
            {
                // Nothing SHIP can put back on its own: the hours stay as they are, and the scheduler stops tracking them.
                return await actions.SaveThenAsync(change, before, () => actions.MayWriteAsync(change.Actor.Account, kid, "logonHours", ct),
                    " (its schedule is gone, so the hours were left as they are)");
            }

            if (known.HoursStopped || kid.LogonHoursUnreadable || (known.HasWritten && kid.LogonHours != known.Written))
            {
                return (BrokerResponse.Fail(change.Request.Id, FamilyErrorCodes.ExtensionRefused,
                    "This account's hours were changed outside SHIP. Ask an administrator to apply its schedule again."), "its logonHours were changed outside SHIP");
            }

            (known.Written, known.HasWritten) = (desired, true);
            return await actions.SaveThenAsync(change, before, () => actions.WriteHoursAsync(change.Actor.Account, kid, desired, ct), string.Empty);
        }, cancellationToken);
    }
}
