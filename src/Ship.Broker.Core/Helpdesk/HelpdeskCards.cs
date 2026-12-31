using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.ContactVerification;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.Questions;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// The user card the helpdesk sees: the profile fields the policy allows, account status, which ways of checking the caller
/// work for this user, the checks that passed, and what the helpdesk may do. Whether answers or an authenticator are set up
/// is read with the broker's rights (the attributes are usually confidential); the answers and secrets never leave it.
/// </summary>
public sealed partial class HelpdeskCards(
    HelpdeskVerifications verifications, SecurityQuestions questions, Authenticators authenticators, Passkeys.Passkeys passkeys, IBrokerMailer mailer,
    PortalAddress portal, ILogger<HelpdeskCards> logger)
{
    private static readonly HelpdeskVerificationMethod[] Methods =
        [HelpdeskVerificationMethod.EmailCode, HelpdeskVerificationMethod.Authenticator, HelpdeskVerificationMethod.SecurityQuestions];

    /// <summary>A user as a list or card shows them; the email only when <see cref="HelpdeskPolicy.ProfileFields"/> lets the helpdesk see it.</summary>
    public static HelpdeskUserSummary Summarize(AdminUserSummary user, HelpdeskPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(policy);
        var mail = ShowsMail(policy) ? user.Mail : null;
        return new HelpdeskUserSummary(user.Id, user.DisplayName, user.SamAccountName, mail, user.OrganizationalUnit, user.Enabled, user.LockedOut);
    }

    /// <summary>Whether <see cref="HelpdeskPolicy.ProfileFields"/> lets the helpdesk see email addresses (and so search by them).</summary>
    public static bool ShowsMail(HelpdeskPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return policy.ProfileFields.Any(name => string.Equals(name?.Trim(), "mail", StringComparison.OrdinalIgnoreCase));
    }

    public async Task<HelpdeskUserCard> BuildAsync(DirectoryAccount helpdesk, HelpdeskPolicy policy, HelpdeskTarget target, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(helpdesk);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(target);
        var user = target.User;
        var card = new HelpdeskUserCard(
            Summarize(user.Summary, policy), [], user.PasswordLastSet, user.PasswordExpires, user.PasswordNeverExpires, user.PasswordMustChange,
            user.LockedOutSince, null, null, target.RecoveryEmail is not null, target.Refusal, [], [], [], null);
        if (target.Refusal is not null)
        {
            return card;
        }

        var (questionsSet, questionsUsable) = await QuestionsAsync(target, cancellationToken);
        var (authenticatorSet, authenticatorUsable) = await AuthenticatorAsync(target, cancellationToken);
        var hasPasskeys = await passkeys.HasAnyAsync(user.Summary.Id, user.Summary.SamAccountName, cancellationToken);
        var address = target.RecoveryEmail;
        var methods = Methods.Where(policy.Uses).Select(method => method switch
        {
            HelpdeskVerificationMethod.EmailCode => new HelpdeskMethodState(method, mailer.IsConfigured && address is not null,
                !mailer.IsConfigured ? "Mail isn't set up, so SHIP can't send codes." : address is null ? "No recovery email on file." : ContactMail.Mask(address)),
            HelpdeskVerificationMethod.Authenticator => new HelpdeskMethodState(method, authenticatorUsable,
                authenticatorSet is null ? "Authenticator apps aren't turned on." : authenticatorUsable ? null : authenticatorSet == true
                    ? "Their authenticator app can't be used to check them." : "No authenticator app set up."),
            _ => new HelpdeskMethodState(method, questionsUsable,
                questionsSet is null ? "Security questions aren't turned on." : questionsUsable ? null : "Not enough security answers set up."),
        }).ToList();

        var passed = verifications.Current(helpdesk.Sid, target.Sid, policy.VerificationLifetime);
        var actions = Enum.GetValues<HelpdeskAction>().Select(action => new HelpdeskActionState(
            action,
            policy.Allows(action) && action switch
            {
                HelpdeskAction.ClearQuestions => questionsSet is not null,
                HelpdeskAction.ResetAuthenticator => authenticatorSet is not null,
                HelpdeskAction.RemovePasskeys => hasPasskeys,
                _ => true,
            },
            policy.AcceptedFor(action),
            HelpdeskVerifications.Satisfies(policy, action, passed).Satisfied,
            HelpdeskPolicy.NeedsRecentSignIn(action))).ToList();

        var reset = policy.AllowPasswordReset
            ? new HelpdeskResetOptions(
                // As the reset itself requires: with no last-set time (it must be changed already), a link can't be tied to the password.
                policy.LinkAddress(portal.Current) is not null && mailer.IsConfigured && address is not null && user.PasswordLastSet is not null,
                address is null ? null : ContactMail.Mask(address),
                policy.SetPasswordLinkLifetime,
                policy.AllowGeneratedPassword,
                policy.AllowTypedPassword,
                policy.RequireMustChange,
                policy.AllowSetPasswordLink && policy.AllowGeneratedPassword)
            : null;

        return card with
        {
            Fields = Fields(policy, user),
            SecurityQuestionsSet = questionsSet,
            AuthenticatorSet = authenticatorSet,
            HasPasskeys = hasPasskeys,
            Methods = methods,
            Verified = passed,
            Actions = actions,
            Reset = reset,
        };
    }

    private static List<HelpdeskField> Fields(HelpdeskPolicy policy, AdminUserDetails user)
    {
        var fields = new List<HelpdeskField>();
        foreach (var name in policy.ProfileFields.Where(name => name is not null).Select(name => name.Trim()).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var value = name.ToUpperInvariant() switch
            {
                "TITLE" => user.Title,
                "DEPARTMENT" => user.Department,
                "COMPANY" => user.Company,
                "PHYSICALDELIVERYOFFICENAME" => user.Office,
                "MAIL" => user.Summary.Mail,
                "TELEPHONENUMBER" => user.TelephoneNumber,
                "MOBILE" => user.Mobile,
                "DESCRIPTION" => user.Description,
                _ => null,
            };
            if (!string.IsNullOrWhiteSpace(value) && HelpdeskPolicy.FieldLabels.TryGetValue(name, out var label))
            {
                fields.Add(new HelpdeskField(label, value));
            }
        }

        return fields;
    }

    /// <summary>Whether answers are set (null: questions are off) and whether enough can be asked to check the caller.</summary>
    private async Task<(bool? Set, bool Usable)> QuestionsAsync(HelpdeskTarget target, CancellationToken cancellationToken)
    {
        if (questions.PolicyOrNull is not { Enabled: true })
        {
            return (null, false);
        }

        try
        {
            var (set, raw) = await questions.ReadAsync(target.Account, cancellationToken);
            return set is null
                ? (false, false)
                : (questions.Usable(set).Count > 0, questions.Select(target.Account, set, raw!) is not null);
        }
#pragma warning disable CA1031 // The card still loads; the questions just can't be used to check the caller.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogStoreUnreadable(logger, ex, target.User.Summary.SamAccountName, "security answers");
            return (false, false);
        }
    }

    /// <summary>Whether an authenticator is set (null: apps are off) and whether it can be used to check the caller.</summary>
    private async Task<(bool? Set, bool Usable)> AuthenticatorAsync(HelpdeskTarget target, CancellationToken cancellationToken)
    {
        if (authenticators.PolicyOrNull is not { Enabled: true })
        {
            return (null, false);
        }

        try
        {
            var read = await authenticators.ReadWithoutSecretAsync(target.Account, cancellationToken);
            return (read.IsSet, read.Record is not null &&
                !await authenticators.UserCanChangeItAsync(target.Account, "it isn't used to check helpdesk callers", cancellationToken));
        }
#pragma warning disable CA1031 // The card still loads; the app just can't be used to check the caller.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogStoreUnreadable(logger, ex, target.User.Summary.SamAccountName, "authenticator app");
            return (false, false);
        }
    }

    [LoggerMessage(EventId = 7575, Level = LogLevel.Error, Message = "The helpdesk couldn't read whether {Account} has {What} set up, so it can't be used to check the caller.")]
    private static partial void LogStoreUnreadable(ILogger logger, Exception exception, string account, string what);
}
