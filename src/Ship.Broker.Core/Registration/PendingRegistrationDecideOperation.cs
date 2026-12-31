using System.Globalization;
using System.Text;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Recovery;
using Ship.Channel;

namespace Ship.Broker.Core.Registration;

/// <summary>
/// <see cref="AdminRegistrationOperations.Decide"/>: turns a waiting account on, or declines it, which leaves it off and
/// tagged as declined (deleting it is the admin's own, separate step). It goes through the same checks as any change to a user
/// (<see cref="AdminActions"/>), only for an account that is still waiting, and the person is emailed which it was.
/// </summary>
/// <remarks>
/// Where the admin's own rights reach (the Windows broker), the description is changed as the admin. A connection that only
/// offers part of the object pages (the Linux broker) can't do that, so there the registration's own service account does,
/// after the directory has accepted the admin changing that account.
/// </remarks>
public sealed class PendingRegistrationDecideOperation(
    AdminActions actions,
    IAdminDirectory directory,
    IAdminObjectDirectory objects,
    IRegistrationDirectory registrations,
    IRecoveryDirectory recovery,
    PendingApprovalMark pendingMark,
    RegistrationMail mail,
    IOptionsMonitor<RegistrationPolicy> policy,
    TimeProvider timeProvider) : IDirectoryWriteOperation
{
    public string Name => AdminRegistrationOperations.Decide;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminRegistrationDecisionRequest>(request, out var input) || input.Account == Guid.Empty)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var approve = input.Approve;
        string? email = null;
        string? displayName = null;
        string? username = null;
        var response = await actions.RunAsync(request, input.Session, input.Account.ToString("D"), approve ? "approve the new account" : "decline the new account",
            alwaysNeedsRecentSignIn: false,
            (_, user) => PendingRegistrations.IsPending(user, policy.CurrentValue.CreateIn)
                ? null
                : (AdminErrorCodes.ChangedMeanwhile, "That account isn't waiting for approval any more. Reload the list.", "the account isn't waiting for approval"),
            async (admin, user, ct) =>
            {
                // Read before the change: a deleted account has no address left.
                (displayName, username) = (user.Summary.DisplayName, user.Summary.SamAccountName);
                email = (await recovery.FindRecoveryAccountBySidAsync(user.Summary.Sid, ct))?.RecoveryEmail;
                return approve ? await ApproveAsync(admin, user, ct) : await DeclineAsync(admin, user, ct);
            }, cancellationToken);

        if (response.Success && email is not null)
        {
            mail.Decided(approve, email, displayName!, username!);
        }

        return response;
    }

    private async Task<AdminChangeOutcome> ApproveAsync(AdminSession admin, AdminUserDetails user, CancellationToken cancellationToken)
    {
        var outcome = await directory.SetEnabledAsync(admin.Account, user.Summary.Id, true, cancellationToken);
        if (outcome != AdminChangeOutcome.Done)
        {
            return outcome;
        }

        await pendingMark.ClearAsync(admin, user.Summary.Id, user.DistinguishedName, user.Summary.SamAccountName, user.Description, cancellationToken);
        return AdminChangeOutcome.Done;
    }

    private async Task<AdminChangeOutcome> DeclineAsync(AdminSession admin, AdminUserDetails user, CancellationToken cancellationToken)
    {
        var tag = string.Create(CultureInfo.InvariantCulture,
            $"{PendingRegistrations.DeclinedDescription} {timeProvider.GetUtcNow():yyyy-MM-dd} by {admin.Account.SamAccountName}");
        if (objects.IsAvailable)
        {
            return await objects.ModifyAsync(
                admin.Account, user.Summary.Id,
                [new AdminModification("description", [Encoding.UTF8.GetBytes(RegistrationPolicy.PendingApprovalDescription)], [Encoding.UTF8.GetBytes(tag)])],
                permissive: false, cancellationToken);
        }

        // Turning off an account that is off changes nothing, but the directory refuses it for an admin who may not change it.
        var allowed = await directory.SetEnabledAsync(admin.Account, user.Summary.Id, false, cancellationToken);
        if (allowed != AdminChangeOutcome.Done)
        {
            return allowed;
        }

        await registrations.ReplacePendingMarkAsync(user.DistinguishedName, tag, cancellationToken);
        return AdminChangeOutcome.Done;
    }
}
