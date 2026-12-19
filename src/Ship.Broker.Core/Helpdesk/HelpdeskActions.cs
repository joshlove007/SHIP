using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// The shared path of every helpdesk change: the helpdesk check, the action allowed by the policy, the target read as the
/// helpdesk user and in scope, the protected-account rules, a recent sign-in where needed, a passed check of the caller, the
/// hourly limit, the change itself (as the helpdesk user), and one audit event naming how the caller was checked.
/// </summary>
public sealed partial class HelpdeskActions(
    HelpdeskGate gate, HelpdeskTargets targets, HelpdeskVerifications verifications, HelpdeskThrottle throttle, HelpdeskCards cards, ILogger<HelpdeskActions> logger)
{
    /// <summary>A check after the shared ones that may wait on something (password rules); its refusal may carry a payload.</summary>
    public delegate Task<Refusal?> Screen(HelpdeskSession helpdesk, HelpdeskPolicy policy, HelpdeskTarget target, CancellationToken cancellationToken);

    public delegate Task<AdminChangeOutcome> Change(HelpdeskSession helpdesk, HelpdeskPolicy policy, HelpdeskTarget target, CancellationToken cancellationToken);

    /// <summary>The answer after the change was made (done, or partly applied); the default is the user card.</summary>
    public delegate Task<BrokerResponse> Respond(
        BrokerRequest request, HelpdeskSession helpdesk, HelpdeskPolicy policy, HelpdeskTarget target, AdminChangeOutcome outcome, CancellationToken cancellationToken);

    /// <summary>Why a <see cref="Screen"/> refused: the answer for the portal and the reason for the event log.</summary>
    public sealed record Refusal(Func<BrokerRequest, BrokerResponse> Response, string Reason);

    /// <summary>How many times a change that met a conflict is read again, checked again and tried again.</summary>
    private const int MaxAttempts = 3;

    /// <summary>A target as the helpdesk names it: an objectGUID from an earlier result. SIDs and DNs aren't accepted.</summary>
    public static AdminTarget? ParseTarget(string? value) =>
        value?.Trim() is { Length: 36 } text && Guid.TryParseExact(text, "D", out var id) && id != Guid.Empty ? AdminTarget.FromGuid(id) : null;

    public static BrokerResponse NotFound(BrokerRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return BrokerResponse.Fail(request.Id, HelpdeskErrorCodes.NotFound, "That user doesn't exist, or the helpdesk can't help with it.");
    }

    public async Task<BrokerResponse> RunAsync(
        BrokerRequest request, SessionRequest? session, string? targetText, IReadOnlyList<HelpdeskAction> actions, string what,
        Screen? screen, Change change, Respond? respond, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(actions);
        ArgumentNullException.ThrowIfNull(change);
        if (ParseTarget(targetText) is not { } target)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (helpdesk, refusal) = await gate.EnterAsync(request, session, cancellationToken);
        if (helpdesk is null)
        {
            return refusal!;
        }

        var policy = gate.Policy;
        var name = helpdesk.Account.SamAccountName;
        if (actions.Where(action => !policy.Allows(action)).Select(action => (HelpdeskAction?)action).FirstOrDefault() is { } off)
        {
            LogRefused(logger, name, what, target.ToString(), $"the policy doesn't allow {off}");
            return BrokerResponse.Fail(request.Id, HelpdeskErrorCodes.ActionOff, "The helpdesk isn't allowed to do that here.");
        }

        if (await targets.ReadAsync(helpdesk.Account, policy, target, cancellationToken) is not { } current)
        {
            LogRefused(logger, name, what, target.ToString(), "no such user, not visible to the helpdesk user, or outside the helpdesk's OUs");
            return NotFound(request);
        }

        var how = string.Empty;
        BrokerResponse Refuse(string code, string message, string reason)
        {
            LogRefused(logger, name, what, current.Label, reason);
            return BrokerResponse.Fail(request.Id, code, message);
        }

        // The shared rules, on the user as read now: before the change, and again before each retry after a conflict.
        BrokerResponse? Checked(HelpdeskTarget user)
        {
            if (user.Refusal is { } refused)
            {
                return Refuse(HelpdeskErrorCodes.Protected, refused, user.RefusalReason ?? "the helpdesk may not change it");
            }

            if (actions.Any(HelpdeskPolicy.NeedsRecentSignIn) && !gate.HasRecentSignIn(helpdesk, policy))
            {
                return Refuse(AdminErrorCodes.ReauthenticationRequired, "This needs a recent sign-in. Sign in again to continue.",
                    helpdesk.Ticket.SignedInAt is { } signedIn
                        ? $"signed in {signedIn:u}, longer ago than the policy allows for this action"
                        : "the session's sign-in time is unknown, so it doesn't count as recent");
            }

            var passed = verifications.Current(helpdesk.Account.Sid, user.Sid, policy.VerificationLifetime);
            var hows = new List<string>();
            foreach (var action in actions)
            {
                var (satisfied, used) = HelpdeskVerifications.Satisfies(policy, action, passed);
                if (!satisfied)
                {
                    return Refuse(HelpdeskErrorCodes.VerificationRequired, VerificationMessage(policy, action), used);
                }

                hows.Add(used);
            }

            how = string.Join("; ", hows.Distinct(StringComparer.Ordinal));
            return null;
        }

        if (Checked(current) is { } early)
        {
            return early;
        }

        if (screen is not null && await screen(helpdesk, policy, current, cancellationToken) is { } screened)
        {
            LogRefused(logger, name, what, current.Label, screened.Reason);
            return screened.Response(request);
        }

        if (!throttle.TryTake((HelpdeskThrottle.ActionsKey(helpdesk.Account.Sid), policy.MaxActionsPerHour)))
        {
            return Refuse(BrokerErrorCodes.Throttled, "You've reached the helpdesk's limit of actions for this hour. Try again later.",
                $"more than {policy.MaxActionsPerHour} actions in an hour");
        }

        AdminChangeOutcome outcome;
        for (var attempt = 1; ; attempt++)
        {
            if (attempt > 1 && Checked(current) is { } refused)
            {
                return refused;
            }

            try
            {
                outcome = await change(helpdesk, policy, current, cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                LogRefused(logger, name, what, current.Label, "the directory call failed: " + ex.GetType().Name);
                throw;
            }

            // Changed by someone else between the read and the write: read it again and start over, checks included.
            if (outcome != AdminChangeOutcome.Conflict || attempt >= MaxAttempts ||
                await targets.ReadAsync(helpdesk.Account, policy, target, cancellationToken) is not { } reread)
            {
                break;
            }

            current = reread;
        }

        switch (outcome)
        {
            case AdminChangeOutcome.Done:
                LogDone(logger, name, what, current.Label, how);
                return respond is null
                    ? BrokerResponse.Ok(request.Id, await CardAsync(helpdesk.Account, policy, current, cancellationToken))
                    : await respond(request, helpdesk, policy, current, outcome, cancellationToken);
            case AdminChangeOutcome.PartiallyApplied:
                LogPartial(logger, name, what, current.Label, how);
                return respond is null
                    ? BrokerResponse.Fail(request.Id, AdminErrorCodes.PartiallyApplied, "The password was reset, but the other changes weren't applied. Check the account.")
                    : await respond(request, helpdesk, policy, current, outcome, cancellationToken);
            case AdminChangeOutcome.NotFound:
                LogRefused(logger, name, what, current.Label, "the user disappeared before the change");
                return NotFound(request);
            case AdminChangeOutcome.AccessDenied:
                return Refuse(AdminErrorCodes.AccessDenied,
                    "Active Directory says you don't have permission to do that. Ask an administrator to delegate it to the helpdesk.", "Active Directory denied access");
            case AdminChangeOutcome.PasswordRejected:
                return Refuse(AdminErrorCodes.PasswordRejected,
                    "The new password doesn't meet the domain's rules. Make it longer or more complex.", "the new password breaks a domain rule");
            case AdminChangeOutcome.MustChangeNotPossible:
                return Refuse(AdminErrorCodes.MustChangeNotPossible,
                    "This account's password is set never to expire, so it can't be made to change it at next sign-in. Send a link instead, or ask an administrator.",
                    "the password never expires, so must change at next sign-in can't apply");
            case AdminChangeOutcome.MayNotChangePassword:
                return Refuse(AdminErrorCodes.MustChangeNotPossible,
                    "This user may not be allowed to change their password (\"User cannot change password\" is on, or SHIP couldn't read their permissions), so they can't be made to change it at next sign-in and couldn't sign in. Nothing was changed. Send a set-password link instead, or ask an administrator to turn off \"User cannot change password\".",
                    "the user may not be allowed to change their password, so must change at next sign-in can't apply");
            case AdminChangeOutcome.Conflict:
                return Refuse(AdminErrorCodes.ChangedMeanwhile, "It changed since you opened it. Reload and try again.", "the user changed meanwhile");
            default:
                return Refuse(BrokerErrorCodes.BrokerError, "The directory couldn't make the change. The broker's event log has the details.", "the directory reported an error");
        }
    }

    /// <summary>The card after a change, from the user as read again now (or as read before, if they can't be read again).</summary>
    public async Task<HelpdeskUserCard> CardAsync(DirectoryAccount helpdesk, HelpdeskPolicy policy, HelpdeskTarget target, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(target);
        var reread = await targets.ReadAsync(helpdesk, policy, AdminTarget.FromGuid(target.User.Summary.Id), cancellationToken);
        return await cards.BuildAsync(helpdesk, policy, reread ?? target, cancellationToken);
    }

    private static string VerificationMessage(HelpdeskPolicy policy, HelpdeskAction action)
    {
        var methods = policy.AcceptedFor(action).Select(HelpdeskVerifications.Describe).ToList();
        var ways = methods.Count switch
        {
            0 => "a way the policy allows",
            1 => methods[0],
            _ => string.Join(", ", methods[..^1]) + " or " + methods[^1],
        };
        return $"Check it's really them first, with {ways}.";
    }

    [LoggerMessage(EventId = 7560, Level = LogLevel.Information, Message = "Helpdesk {Helpdesk}: {Action} for {Target} succeeded; {How}.")]
    private static partial void LogDone(ILogger logger, string helpdesk, string action, string target, string how);

    [LoggerMessage(EventId = 7561, Level = LogLevel.Warning, Message = "Helpdesk {Helpdesk}: {Action} for {Target} refused: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string helpdesk, string action, string target, string reason);

    [LoggerMessage(EventId = 7571, Level = LogLevel.Warning, Message = "Helpdesk {Helpdesk}: {Action} for {Target} only partly applied: the password was reset, the rest wasn't; {How}.")]
    private static partial void LogPartial(ILogger logger, string helpdesk, string action, string target, string how);
}
