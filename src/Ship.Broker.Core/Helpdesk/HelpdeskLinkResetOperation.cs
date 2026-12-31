using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PasswordQuality;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// <see cref="HelpdeskOperations.LinkReset"/>: sets the password a "set your password" link allows. Anonymous, so the link is
/// the only proof, and it's checked again in full: the helpdesk is still on with links, the helpdesk user who sent it is still
/// enabled and on the helpdesk, and the account is still the same one, in scope and not protected. The password is then set
/// as that helpdesk user (S4U), so Active Directory's delegation decides, exactly as if they had set it themselves. A link
/// that can't be used gets the same answer whatever the reason, no sooner than the failure floor; a few links are worked on at
/// once at most. It runs under the broker's directory write lock (taken here, so the failure floor is waited out without it),
/// and a password changed since the link was sent ends it. Once the password is set, the account's owner gets a notice (<see cref="NotificationsPolicy.PasswordReset"/>)
/// naming the helpdesk user who sent the link; nothing about it reaches whoever used the link.
/// </summary>
public sealed partial class HelpdeskLinkResetOperation(
    HelpdeskLinks links,
    HelpdeskGate gate,
    HelpdeskTargets targets,
    IAccountDirectory accounts,
    IAdminDirectory directory,
    PasswordQualityChecker quality,
    SecurityNotices notices,
    IOptionsMonitor<HelpdeskPolicy> policy,
    BrokerOperationOptions options,
    TimeProvider timeProvider,
    DirectoryWriteLock writes,
    AdminInvites invites,
    InviteEnrollments enrollments,
    Authenticators authenticators,
    ILogger<HelpdeskLinkResetOperation> logger) : IDirectoryChangeOperation, IDisposable
{
    /// <summary>Links being used at the same time, across the broker; more are told it's busy.</summary>
    public const int MaxConcurrent = 4;

    private readonly SemaphoreSlim _slots = new(MaxConcurrent, MaxConcurrent);

    public string Name => HelpdeskOperations.LinkReset;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<HelpdeskLinkResetRequest>(request, out var input) || !BrokerRequests.IsValidPassword(input.NewPassword))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var started = timeProvider.GetTimestamp();
        if (!await _slots.WaitAsync(TimeSpan.Zero, cancellationToken))
        {
            return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Busy, "SHIP is busy. Try again in a moment.");
        }

        BrokerResponse response;
        bool refused;
        try
        {
            // The directory write lock is taken here rather than by the router, so it covers the checks and the change but not
            // the wait below: an unusable link must never hold up other changes for the failure floor. Taken before the link
            // is looked at, so a busy broker gives every link the same answer.
            using var held = await writes.TryEnterAsync(request, timeProvider, cancellationToken);
            if (held is null)
            {
                return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Busy, "SHIP is still making another change to the directory. Try again in a moment.");
            }

            (response, refused) = await ResetAsync(request, input, cancellationToken);
        }
        finally
        {
            _slots.Release();
        }

        // The wait that makes refusals look alike isn't work, so it doesn't hold one of the few slots.
        if (refused)
        {
            await HelpdeskLinkCheckOperation.HoldAsync(options, timeProvider, started, cancellationToken);
        }

        return response;
    }

    public void Dispose() => _slots.Dispose();

    /// <summary>The answer, and whether it's the refusal every unusable link gets (which waits out the failure floor).</summary>
    private async Task<(BrokerResponse Response, bool Refused)> ResetAsync(BrokerRequest request, HelpdeskLinkResetRequest input, CancellationToken cancellationToken)
    {
        if (links.Claim(input.Token) is not { } link)
        {
            return (Invalid(request, "(unknown)", "the link is unknown, expired, used or being used"), true);
        }

        var spent = false;
        var usedATry = false;
        try
        {
            var (current, helpdesk, target, reason) = link.FromAdmin
                ? await invites.CheckAsync(link, cancellationToken)
                : await CheckAsync(link, cancellationToken);
            if (reason is not null)
            {
                links.Spend(link);
                spent = true;
                return (Invalid(request, link.SamAccountName, reason), true);
            }

            var user = target!.User;
            // Whoever holds the link acts as the account it was sent for, the way a recovery proof names who acts.
            AuditScope.SetActor(target.Account);
            var owner = new PasswordOwner(user.Summary.SamAccountName, user.Summary.SamAccountName, user.Summary.DisplayName, user.GivenName, user.Surname);
            var verdict = await quality.CheckAsync(input.NewPassword, owner, "set-password link from " + helpdesk!.SamAccountName, cancellationToken);
            if (!verdict.IsAllowed)
            {
                usedATry = !verdict.RulesUnavailable;
                LogRefused(logger, link.SamAccountName, "the new password breaks the password rules: " + verdict.Codes);
                return (verdict.ToResponse(request), false);
            }

            AdminChangeOutcome outcome;
            var unlock = (link.FromAdmin || current!.AllowUnlock) && link.MayUnlock && user.Summary.LockedOut;
            try
            {
                outcome = await directory.ResetPasswordAsync(helpdesk, user.Summary.Id, input.NewPassword, mustChangeAtNextSignIn: false, unlock, cancellationToken);
            }
            catch
            {
                // The password may have been set even though the answer never came, so the link can't be trusted to be unused.
                links.Spend(link);
                spent = true;
                throw;
            }

            switch (outcome)
            {
                case AdminChangeOutcome.Done or AdminChangeOutcome.PartiallyApplied:
                    links.Spend(link);
                    spent = true;
                    var note = outcome == AdminChangeOutcome.Done ? string.Empty : " Unlocking it didn't work.";
                    if (link.FromAdmin)
                    {
                        LogInvited(logger, target.Label, helpdesk.SamAccountName, note);
                    }
                    else
                    {
                        LogReset(logger, target.Label, helpdesk.SamAccountName, note);
                    }

                    if (link.FromAdmin)
                    {
                        notices.ByAdmin(SecurityEvent.PasswordReset, target.Sid, user.Summary.SamAccountName, helpdesk);
                    }
                    else
                    {
                        notices.ByHelpdesk(SecurityEvent.PasswordSetWithLink, target.Sid, user.Summary.SamAccountName, helpdesk, request);
                    }

                    // An invite also sets up the second factor: the next sign-in asks for it.
                    var enrol = link.Enrol && authenticators.PolicyOrNull is { Enabled: true, SignIn: not AuthenticatorSignIn.Off };
                    if (enrol)
                    {
                        enrollments.Add(target.Sid);
                    }

                    // Unlocking wasn't allowed, or it didn't work: the page mustn't tell them they can sign in now.
                    var stillLocked = user.Summary.LockedOut && (!unlock || outcome == AdminChangeOutcome.PartiallyApplied);
                    return (BrokerResponse.Ok(request.Id, new HelpdeskLinkResetResult(user.Summary.SamAccountName, target.Sid, stillLocked, enrol)), false);
                case AdminChangeOutcome.PasswordRejected:
                    usedATry = true;
                    LogRefused(logger, link.SamAccountName, "the new password breaks a domain rule");
                    return (BrokerResponse.Fail(request.Id, BrokerErrorCodes.PasswordRejected,
                        "The new password doesn't meet the domain's rules. It may be too short or too simple, or match one of your recent passwords."), false);
                default:
                    links.Spend(link);
                    spent = true;
                    return (Invalid(request, link.SamAccountName, $"the directory refused the change as {helpdesk.SamAccountName} ({outcome})"), true);
            }
        }
        finally
        {
            if (!spent)
            {
                links.Release(link, usedATry);
            }
        }
}

    /// <summary>Everything the link depends on, checked again now; a reason (for the event log) when it can't be used.</summary>
    private async Task<(HelpdeskPolicy? Policy, DirectoryAccount? Helpdesk, HelpdeskTarget? Target, string? Reason)> CheckAsync(HelpdeskLink link, CancellationToken cancellationToken)
    {
        if (policy.CurrentOrNull() is not { } current)
        {
            return (null, null, null, "the Helpdesk section of the policy can't be used");
        }

        if (!current.Enabled || !current.AllowPasswordReset || !current.AllowSetPasswordLink)
        {
            return (null, null, null, "the helpdesk, its password resets or its links are turned off");
        }

        if (await accounts.FindBySidAsync(link.HelpdeskSid, cancellationToken) is not { } helpdesk || !AccountPolicy.CanSignIn(helpdesk))
        {
            return (null, null, null, $"the helpdesk user who sent it ({link.HelpdeskName}) can't be found or is disabled");
        }

        if (await gate.AccessAsync(helpdesk, current, cancellationToken) != HelpdeskAccess.Helpdesk)
        {
            return (null, null, null, $"the helpdesk user who sent it ({helpdesk.SamAccountName}) may no longer use the helpdesk");
        }

        var target = await targets.ReadAsync(helpdesk, current, AdminTarget.FromGuid(link.TargetId), cancellationToken);
        if (target is null || !string.Equals(target.Sid, link.TargetSid, StringComparison.OrdinalIgnoreCase))
        {
            return (null, null, null, "the account is gone, was replaced, or is no longer in the helpdesk's OUs");
        }

        if (target.Refusal is not null)
        {
            return (null, null, null, "the helpdesk may no longer change it: " + target.RefusalReason);
        }

        // A password set since the link went out (by the owner, an admin or another reset) ends the link, so whoever holds it
        // can't undo that change.
        return link.PasswordState is (null, false) || (target.User.PasswordLastSet, target.User.PasswordMustChange) != link.PasswordState
            ? (null, null, null, "the account's password changed since the link was sent")
            : (current, helpdesk, target, null);
    }

    private BrokerResponse Invalid(BrokerRequest request, string account, string reason)
    {
        LogRefused(logger, account, reason);
        return BrokerResponse.Fail(request.Id, HelpdeskErrorCodes.LinkInvalid, HelpdeskLinkCheckOperation.InvalidMessage);
    }

    [LoggerMessage(EventId = 7569, Level = LogLevel.Information, Message = "The password of {Target} was set with a set-password link from helpdesk {Helpdesk}.{Note}")]
    private static partial void LogReset(ILogger logger, string target, string helpdesk, string note);

    [LoggerMessage(EventId = 7026, Level = LogLevel.Information, Message = "The password of {Target} was set with the invite link from admin {Admin}.{Note}")]
    private static partial void LogInvited(ILogger logger, string target, string admin, string note);

    [LoggerMessage(EventId = 7578, Level = LogLevel.Warning, Message = "Setting a password with a set-password link refused for {Account}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string account, string reason);
}
