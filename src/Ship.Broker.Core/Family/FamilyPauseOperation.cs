using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Family;

/// <summary>
/// <see cref="FamilyOperations.Pause"/>: pausing disables the kid's account now, as the parent or admin (S4U), and SHIP
/// remembers who paused it; unpausing enables it again. Only an account paused here can be unpaused here: one disabled by
/// someone else (an administrator in ADUC, say) stays disabled, so a parent can never undo that. When bedtime is on for the
/// kid and their hours haven't started, unpausing leaves the account disabled until they do (not while the hours were changed
/// outside SHIP: bedtime doesn't follow the schedule then). A pause or unpause with nothing to write still needs the parent's
/// own right to write userAccountControl.
/// </summary>
public sealed class FamilyPauseOperation(FamilyActions actions) : IDirectoryWriteOperation
{
    public string Name => FamilyOperations.Pause;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<FamilyPauseRequest>(request, out var input))
        {
            return Task.FromResult(BrokerRequests.InvalidRequest(request));
        }

        return actions.RunAsync(request, input.Session, input.Kid, input.AsAdmin, input.Paused ? "pause" : "unpause", needsRecentSignIn: false, async (change, ct) =>
        {
            var (kid, known) = (change.Kid, change.KidState);
            if (kid.UserAccountControl is null)
            {
                return (BrokerResponse.Fail(change.Request.Id, BrokerErrorCodes.BrokerError, "SHIP couldn't read whether the account is enabled, so it changed nothing."),
                    "userAccountControl couldn't be read");
            }

            // Marked paused, but someone enabled it since: that's theirs now, so it no longer counts as paused here.
            var ended = known.Paused && !kid.Disabled;
            if (ended)
            {
                (known.PausedAt, known.PausedBy) = (null, null);
            }

            if (!input.Paused && !known.Paused)
            {
                if (kid.Disabled)
                {
                    return (BrokerResponse.Fail(change.Request.Id, FamilyErrorCodes.NotPaused, "This account wasn't paused here. Ask an administrator to enable it."), "it wasn't paused here");
                }

                // Saved now, so a disable that follows can't be unpaused here before the scheduler notices.
                return !ended || actions.TrySave(change.State)
                    ? (null, " (it wasn't paused)")
                    : (BrokerResponse.Fail(change.Request.Id, BrokerErrorCodes.BrokerError, FamilyActions.StateNotSavedMessage), "family.json couldn't be saved");
            }

            if (input.Paused && known.Paused)
            {
                return (null, " (it was paused already)");
            }

            // Disabled by someone else: pausing it would let it be unpaused (enabled) here, undoing their change.
            if (input.Paused && kid.Disabled && !known.AtBedtime)
            {
                return (BrokerResponse.Fail(change.Request.Id, FamilyErrorCodes.NotPaused, "This account is already disabled. Ask an administrator."),
                    "it's disabled already, and not by bedtime");
            }

            var disable = input.Paused;
            if (input.Paused)
            {
                (known.PausedAt, known.PausedBy, known.AtBedtime, known.BedtimePending) = (change.Now, change.Actor.Actor, false, false);
            }
            else
            {
                (known.PausedAt, known.PausedBy) = (null, null);
                // Bedtime takes over again: the account stays off until the kid's hours start.
                if (change.Policy.Bedtime && known.Bedtime && !FamilyHours.ChangedOutside(known, kid) && FamilyHours.SchedulesKnown(known, change.Policy) &&
                    FamilyHours.AllowedAt(known, change.Policy, change.Zone, change.Now) == false)
                {
                    known.AtBedtime = true;
                    disable = true;
                }
            }

            return await actions.SaveThenAsync(change, () => actions.SetDisabledAsync(change.Actor.Account, kid, disable, ct),
                disable && !input.Paused ? " (kept disabled until bedtime ends)" : string.Empty);
        }, cancellationToken);
    }
}
