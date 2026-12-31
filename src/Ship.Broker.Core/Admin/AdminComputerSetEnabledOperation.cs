using System.Globalization;
using System.Text;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminObjectOperations.SetComputerEnabled"/>, as the admin. Domain controllers are never changed. The account
/// disabled bit is flipped by removing the exact userAccountControl value read and adding the new one in one modify, so a
/// change someone else made meanwhile is never undone: Active Directory refuses the modify and it's read and tried again,
/// with every shared rule checked again on what was read (a computer that became a domain controller meanwhile is refused).
/// </summary>
public sealed class AdminComputerSetEnabledOperation(AdminObjectActions actions, AdminObjects objects) : IDirectoryWriteOperation
{
    private const long AccountDisabled = 0x2;
    private const int Attempts = 3;

    public string Name => AdminObjectOperations.SetComputerEnabled;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminSetEnabledRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { } target)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var action = input.Enabled ? "enable computer" : "disable computer";
        var (admin, state, refusal) = await actions.EnterAsync(request, input.Session, target, action, needsRecentSignIn: false, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        if (state!.Details.Summary.Kind != AdminObjectKind.Computer)
        {
            return actions.Refuse(request, admin!, action, state, AdminErrorCodes.WrongKind, "That isn't a computer.", "not a computer");
        }

        for (var attempt = 1; ; attempt++)
        {
            if (state.Entry.Number("userAccountControl") is not { } flags)
            {
                return actions.Failed(request, admin!, action, state, AdminChangeOutcome.AccessDenied);
            }

            var updated = input.Enabled ? flags & ~AccountDisabled : flags | AccountDisabled;
            var outcome = updated == flags
                ? AdminChangeOutcome.Done
                : await actions.ApplyAsync(admin!, action, state, () => objects.Directory.ModifyAsync(admin!.Account, state.Id,
                    [new AdminModification("userAccountControl", [Number(flags)], [Number(updated)])], permissive: false, cancellationToken));
            if (outcome == AdminChangeOutcome.Conflict && attempt < Attempts &&
                await objects.ReadAsync(admin!.Account, AdminTarget.FromGuid(state.Id), cancellationToken) is { } reread)
            {
                // Checked again as read now: it may have become a domain controller, or protected, meanwhile.
                if (reread.Details.Summary.Kind != AdminObjectKind.Computer)
                {
                    return actions.Refuse(request, admin, action, reread, AdminErrorCodes.WrongKind, "That isn't a computer.", "not a computer");
                }

                if (await actions.CheckAsync(request, admin, reread, action, needsRecentSignIn: false, ownAccountTab: false, cancellationToken) is { } changed)
                {
                    return changed;
                }

                state = reread;
                continue;
            }

            if (outcome != AdminChangeOutcome.Done)
            {
                return actions.Failed(request, admin!, action, state, outcome);
            }

            actions.Done(admin!, action, state);
            var current = await objects.ReadAsync(admin!.Account, AdminTarget.FromGuid(state.Id), cancellationToken);
            return BrokerResponse.Ok(request.Id, (current ?? state).Details);
        }
    }

    private static byte[] Number(long value) => Encoding.UTF8.GetBytes(value.ToString(CultureInfo.InvariantCulture));
}
