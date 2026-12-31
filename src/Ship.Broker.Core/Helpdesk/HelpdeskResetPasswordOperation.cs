using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.ContactVerification;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PasswordQuality;
using Ship.Channel;
using Ship.Core.Passwords;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// <see cref="HelpdeskOperations.ResetPassword"/>, in one of three ways the policy allows:
/// <list type="bullet">
/// <item>a "set your password" link to the user's recovery email (preferred): nothing changes now, and when the user opens it
/// and chooses a password it's set as the helpdesk user who sent it, after every check runs again;</item>
/// <item>a random password the broker generates (from the user's fine-grained password policy, or the domain's), shown to the helpdesk once;</item>
/// <item>a password the helpdesk types.</item>
/// </list>
/// SHIP's password rules always apply to generated and typed passwords (the helpdesk can't accept a warning), and by default
/// they have to be changed at the next sign-in. A reset tells the user when <see cref="NotificationsPolicy.PasswordReset"/> is
/// on; a link tells them when they use it (<see cref="HelpdeskLinkResetOperation"/>). A reset with "must change" is refused
/// while the user may not change their password, or SHIP can't read whether they may (<see cref="PasswordChangeAllowed"/>,
/// as in the admin console).
/// </summary>
public sealed partial class HelpdeskResetPasswordOperation(
    HelpdeskActions actions,
    IAdminDirectory directory,
    IAdminAccountDirectory accounts,
    HelpdeskPasswordPolicy passwords,
    PasswordQualityChecker quality,
    HelpdeskLinks links,
    HelpdeskVerifications verifications,
    HelpdeskThrottle throttle,
    IBrokerMailer mailer,
    SecurityNotices notices,
    MailComposer composer,
    PortalAddress portal,
    ILogger<HelpdeskResetPasswordOperation> logger) : IDirectoryWriteOperation
{
    /// <summary>The page of the portal a link opens; the token follows after #, so it never reaches a server log.</summary>
    public const string LinkPath = "/set-password#";

    /// <summary>How many generated passwords are tried before giving up on SHIP's rules (they almost always pass the first time).</summary>
    private const int GenerateAttempts = 5;

    public string Name => HelpdeskOperations.ResetPassword;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<HelpdeskResetRequest>(request, out var input) || !Enum.IsDefined(input.Mode) ||
            (input.Mode == HelpdeskResetMode.Typed ? !BrokerRequests.IsValidPassword(input.NewPassword) : input.NewPassword is not null))
        {
            return Task.FromResult(BrokerRequests.InvalidRequest(request));
        }

        var mode = input.Mode;
        var isLink = mode is HelpdeskResetMode.Link or HelpdeskResetMode.Shown;
        var unlock = !isLink && input.Unlock;
        var mustChange = !isLink && input.MustChangeAtNextSignIn;
        var what = mode switch
        {
            HelpdeskResetMode.Link => "send a set-password link",
            HelpdeskResetMode.Shown => "show a set-password link",
            HelpdeskResetMode.Generated => "reset password (generated)",
            _ => "reset password (typed)",
        } + (mustChange ? ", must change at next sign-in" : string.Empty) + (unlock ? ", unlock" : string.Empty);
        HelpdeskAction[] needed = unlock ? [HelpdeskAction.ResetPassword, HelpdeskAction.Unlock] : [HelpdeskAction.ResetPassword];

        var password = input.NewPassword;
        (string Token, HelpdeskLink Link)? issued = null;

        async Task<HelpdeskActions.Refusal?> ScreenAsync(HelpdeskSession helpdesk, HelpdeskPolicy policy, HelpdeskTarget target, CancellationToken ct)
        {
            static HelpdeskActions.Refusal Refuse(string code, string message, string reason) => new(r => BrokerResponse.Fail(r.Id, code, message), reason);
            switch (mode)
            {
                case HelpdeskResetMode.Link when policy.LinkAddress(portal.Current) is null:
                    return Refuse(HelpdeskErrorCodes.ActionOff, "Set-password links aren't set up here.", "set-password links are off, or there's no portal address (Notifications:PortalAddress) for them");
                case HelpdeskResetMode.Link when !mailer.IsConfigured:
                    return Refuse(HelpdeskErrorCodes.MethodUnavailable, "Mail isn't set up, so SHIP can't send links.", "mail isn't configured");
                case HelpdeskResetMode.Link when target.RecoveryEmail is null:
                    return Refuse(HelpdeskErrorCodes.MethodUnavailable, "They have no recovery email on file, so a link can't reach them.", "no recovery email on file");
                case HelpdeskResetMode.Link when target.User.PasswordLastSet is null:
                    // A link ends when the password changes, told by when it was last set; with none to go by (it must be changed
                    // already), a later reset couldn't be told apart, so a link could undo it.
                    return Refuse(HelpdeskErrorCodes.MethodUnavailable,
                        "This account has to change its password at the next sign-in already, so SHIP can't send it a link. Use a generated or typed password instead.",
                        "the account's password has no last-set time to tie a link to");
                case HelpdeskResetMode.Link:
                    return throttle.TryTake((HelpdeskThrottle.MailKey(target.Sid), HelpdeskThrottle.MailsPerAccount))
                        ? null
                        : Refuse(BrokerErrorCodes.Throttled, "This account has been sent enough mail for now. Try again later.", "the hourly limit of mails to this account was reached");
                // Whoever sees the link can set the password with it, so it takes being allowed to see a password too.
                case HelpdeskResetMode.Shown when !policy.AllowSetPasswordLink || !policy.AllowGeneratedPassword:
                    return Refuse(HelpdeskErrorCodes.ActionOff, "Showing set-password links isn't allowed here.", "links or generated passwords are off");
                case HelpdeskResetMode.Shown:
                    return null;
                case HelpdeskResetMode.Generated when !policy.AllowGeneratedPassword:
                    return Refuse(HelpdeskErrorCodes.ActionOff, "Generated passwords aren't allowed here.", "generated passwords are off");
                case HelpdeskResetMode.Typed when !policy.AllowTypedPassword:
                    return Refuse(HelpdeskErrorCodes.ActionOff, "Typed passwords aren't allowed here.", "typed passwords are off");
            }

            if (policy.RequireMustChange && !mustChange)
            {
                return Refuse(HelpdeskErrorCodes.ActionOff, "Here, a password set by the helpdesk has to be changed at the next sign-in.", "the policy requires must change at next sign-in");
            }

            var user = target.User;
            var owner = new PasswordOwner(user.Summary.SamAccountName, user.Summary.SamAccountName, user.Summary.DisplayName, user.GivenName, user.Surname);
            var flow = "helpdesk reset by " + helpdesk.Account.SamAccountName;
            var rules = quality.Rules;
            if (mode == HelpdeskResetMode.Typed)
            {
                var verdict = await quality.CheckAsync(rules, password!, owner, flow, ct);
                return verdict.IsAllowed ? null : new HelpdeskActions.Refusal(r => verdict.ToResponse(r), "the new password breaks the password rules: " + verdict.Codes);
            }

            // The user's own fine-grained policy (or the domain's), so the domain controller takes what's generated.
            var shape = (await passwords.ForAsync(helpdesk.Account, target, rules, ct)).Policy;
            PasswordQualityVerdict? last = null;
            for (var attempt = 0; attempt < GenerateAttempts; attempt++)
            {
                var candidate = PasswordGenerator.Generate(shape, user.Summary.SamAccountName, user.Summary.DisplayName);
                last = await quality.CheckAsync(rules, candidate, owner, flow, ct);
                if (last.IsAllowed)
                {
                    password = candidate;
                    return null;
                }

                if (last.RulesUnavailable)
                {
                    break;
                }
            }

            var refused = last!;
            return new HelpdeskActions.Refusal(r => refused.ToResponse(r), "no generated password met the password rules: " + refused.Codes);
        }

        async Task<AdminChangeOutcome> ChangeAsync(HelpdeskSession helpdesk, HelpdeskPolicy policy, HelpdeskTarget target, CancellationToken ct)
        {
            if (mode == HelpdeskResetMode.Link)
            {
                return SendLink(helpdesk, policy, target, out issued);
            }

            if (mode == HelpdeskResetMode.Shown)
            {
                issued = Issue(helpdesk, policy, target, enrol: true);
                if (issued is not { } shown)
                {
                    return AdminChangeOutcome.Failed;
                }

                LogLinkShown(logger, helpdesk.Account.SamAccountName, target.Label, shown.Link.ExpiresAt);
                return AdminChangeOutcome.Done;
            }

            // As the admin console's reset does, right before the reset (under the directory write lock): a user who may not
            // change their password couldn't sign in having to.
            var outcome = mustChange && await PasswordChangeAllowed.MayChangeAsync(accounts, helpdesk.Account, target.User.Summary.Id, ct) != true
                ? AdminChangeOutcome.MayNotChangePassword
                : await directory.ResetPasswordAsync(helpdesk.Account, target.User.Summary.Id, password!, mustChange, unlock, ct);
            if (outcome is AdminChangeOutcome.Done or AdminChangeOutcome.PartiallyApplied)
            {
                links.EndFor(target.Sid);
                notices.ByHelpdesk(SecurityEvent.PasswordReset, target.Sid, target.User.Summary.SamAccountName, helpdesk.Account);
            }

            return outcome;
        }

        async Task<BrokerResponse> RespondAsync(
            BrokerRequest r, HelpdeskSession helpdesk, HelpdeskPolicy policy, HelpdeskTarget target, AdminChangeOutcome outcome, CancellationToken ct) =>
            BrokerResponse.Ok(r.Id, new HelpdeskResetResult(
                await actions.CardAsync(helpdesk.Account, policy, target, ct),
                mode == HelpdeskResetMode.Generated ? password : null,
                mode == HelpdeskResetMode.Link && issued is not null && target.RecoveryEmail is { } address ? ContactMail.Mask(address) : null,
                issued?.Link.ExpiresAt,
                outcome == AdminChangeOutcome.PartiallyApplied,
                target.Sid,
                // Without a portal address the portal completes it with its own.
                mode == HelpdeskResetMode.Shown && issued is { } made ? (policy.LinkAddress(portal.Current) ?? string.Empty) + LinkPath + made.Token : null));

        return actions.RunAsync(request, input.Session, input.Target, needed, what, ScreenAsync, ChangeAsync, RespondAsync, cancellationToken);
    }

    private (string Token, HelpdeskLink Link)? Issue(HelpdeskSession helpdesk, HelpdeskPolicy policy, HelpdeskTarget target, bool enrol)
    {
        var user = target.User.Summary;
        return links.Issue(helpdesk.Account.Sid, helpdesk.Account.SamAccountName, user.Id, user.Sid, user.SamAccountName, user.DisplayName, policy.SetPasswordLinkLifetime,
            (target.User.PasswordLastSet, target.User.PasswordMustChange),
            // Using the link unlocks the account only when the caller check done now also meets the unlock rule.
            policy.AllowUnlock && HelpdeskVerifications.Satisfies(policy, HelpdeskAction.Unlock, verifications.Current(helpdesk.Account.Sid, target.Sid, policy.VerificationLifetime)).Satisfied,
            enrol: enrol);
    }

    private AdminChangeOutcome SendLink(HelpdeskSession helpdesk, HelpdeskPolicy policy, HelpdeskTarget target, out (string Token, HelpdeskLink Link)? issued)
    {
        issued = Issue(helpdesk, policy, target, enrol: false);
        if (issued is not { } sent || target.RecoveryEmail is not { } address || policy.LinkAddress(portal.Current) is not { } site)
        {
            return AdminChangeOutcome.Failed;
        }

        var mail = HelpdeskMail.Link(composer, target.Account, address, site + LinkPath + sent.Token, sent.Link.ExpiresAt, helpdesk.Account.DisplayName);
        var name = helpdesk.Account.SamAccountName;
        var label = target.Label;
        _ = Task.Run(async () =>
        {
            try
            {
                await mailer.SendAsync(mail, CancellationToken.None);
            }
#pragma warning disable CA1031 // A background send has nobody to report to but the event log.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                links.Spend(sent.Link);
                LogLinkSendFailed(logger, ex, name, label);
            }
        }, CancellationToken.None);

        LogLinkSent(logger, name, label, sent.Link.ExpiresAt);
        return AdminChangeOutcome.Done;
    }

    [LoggerMessage(EventId = 7567, Level = LogLevel.Information, Message = "Helpdesk {Helpdesk}: a set-password link for {Target} was sent to their recovery email; it works until {ExpiresAt:u}.")]
    private static partial void LogLinkSent(ILogger logger, string helpdesk, string target, DateTimeOffset expiresAt);

    [LoggerMessage(EventId = 7582, Level = LogLevel.Information, Message = "Helpdesk {Helpdesk}: a set-password link for {Target} was shown to them; it works until {ExpiresAt:u}.")]
    private static partial void LogLinkShown(ILogger logger, string helpdesk, string target, DateTimeOffset expiresAt);

    [LoggerMessage(EventId = 7568, Level = LogLevel.Error, Message = "Helpdesk {Helpdesk}: sending the set-password link for {Target} failed, so the link was ended.")]
    private static partial void LogLinkSendFailed(ILogger logger, Exception exception, string helpdesk, string target);
}
