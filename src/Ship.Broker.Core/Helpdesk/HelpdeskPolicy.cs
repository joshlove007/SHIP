using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;
using Ship.Channel;

using Ship.Broker.Core.Sessions;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// The <c>Helpdesk</c> section of the broker policy (<c>policy.json</c> on the DC): who may help callers, for whom, with what,
/// and how the caller is checked first. Every change runs as the helpdesk user (S4U), so Active Directory's own permissions
/// (its delegation) still decide; this only narrows them.
/// </summary>
/// <example>
/// <code>
/// "Helpdesk": {
///   "Enabled": true,
///   "Groups": [ "Helpdesk" ],
///   "ScopeOus": [ "OU=Staff,DC=example,DC=com" ],
///   "ProfileFields": [ "title", "department", "mail", "telephoneNumber" ],
///   "AllowClearQuestions": false,
///   "UnlockVerification": "AnyMethod",
///   "AllowSetPasswordLink": true,
///   "AllowTypedPassword": false
/// }
/// </code>
/// </example>
[SettingsSection("Helpdesk", Description = "Let a helpdesk group reset passwords, unlock accounts and more for people in the OUs you choose, after checking the caller is who they say. Active Directory's own permissions still apply.", Order = 18)]
public sealed class HelpdeskPolicy : IValidatableObject, IEveryTimeAge
{
    public const string SectionName = "Helpdesk";

    /// <summary>The fields the card may show, with their labels. Nothing else is ever shown to the helpdesk.</summary>
    public static IReadOnlyDictionary<string, string> FieldLabels { get; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["title"] = "Job title",
        ["department"] = "Department",
        ["company"] = "Company",
        ["physicalDeliveryOfficeName"] = "Office",
        ["mail"] = "Email",
        ["telephoneNumber"] = "Phone",
        ["mobile"] = "Mobile phone",
        ["description"] = "Description",
    };

    /// <summary>Turns the helpdesk on. Default: off.</summary>
    [Display(Name = "Turn on the helpdesk", Description = "Shows the Helpdesk page to members of the helpdesk groups.", GroupName = "General", Order = 10)]
    public bool Enabled { get; set; }

    /// <summary>
    /// Groups (sAMAccountName or distinguished name) whose members, nested ones included, may use the helpdesk. A group that
    /// can't be found lets nobody in. Default: none.
    /// </summary>
    [Display(Name = "Helpdesk groups", Description = "Members, including members of nested groups, may use the helpdesk. Everything they do still runs with their own Active Directory permissions.", GroupName = "General", Order = 20)]
    [SettingEditor(SettingEditor.Group)]
    [MaxLength(20)]
    public IReadOnlyList<string> Groups { get; set; } = [];

    /// <summary>
    /// OUs (sub-OUs included) whose users the helpdesk may find and help. Nobody outside them is shown or changed. Default:
    /// none, which is refused while the helpdesk is on.
    /// </summary>
    [Display(Name = "OUs the helpdesk helps", Description = "The helpdesk finds and helps only users in these OUs, sub-OUs included.", GroupName = "General", Order = 30)]
    [SettingEditor(SettingEditor.DistinguishedName)]
    [MaxLength(50)]
    public IReadOnlyList<string> ScopeOus { get; set; } = [];

    /// <summary>
    /// What the user card shows besides the name, username and account status, in order. Only these can be chosen: title,
    /// department, company, physicalDeliveryOfficeName, mail, telephoneNumber, mobile and description. Default: job title,
    /// department, email and phone.
    /// </summary>
    [Display(Name = "Profile fields shown", Description = "Shown on the user card, in this order. Choose from title, department, company, physicalDeliveryOfficeName, mail, telephoneNumber, mobile and description.", GroupName = "General", Order = 40)]
    [SettingEditor(SettingEditor.LdapAttribute)]
    [MaxLength(8)]
    public IReadOnlyList<string> ProfileFields { get; set; } = ["title", "department", "mail", "telephoneNumber"];

    /// <summary>Password resets, clearing security questions and resetting authenticator apps need a sign-in at most this old. Default: 15 minutes.</summary>
    [Display(Name = "Recent sign-in for sensitive actions", Description = "Password resets, clearing security questions and resetting authenticator apps need a confirm at most this old. Unlocking doesn't. Only matters while its group is set to Every time, and only below 5 minutes: a confirm then counts for one action, or for 5 minutes if unused, whichever is shorter.", GroupName = "General", Order = 50)]
    [Range(typeof(TimeSpan), "00:01:00", "08:00:00", ErrorMessage = "Choose between 1 minute and 8 hours.")]
    public TimeSpan MaxSignInAge { get; set; } = TimeSpan.FromMinutes(15);

    TimeSpan IEveryTimeAge.EveryTimeAge { get => MaxSignInAge; set => MaxSignInAge = value; }

    /// <summary>
    /// In direct LDAP mode the helpdesk can't act as the helpdesk user, so changes use the service account's rights, limited
    /// to <c>DirectLdap:AdminOus</c>. Only then is the helpdesk offered there. Default: off.
    /// </summary>
    [Display(Name = "Allow in direct LDAP mode", Description = "Without the SHIP broker the helpdesk can't act as the helpdesk user: changes use the service account's rights, only for accounts in the OUs the Direct LDAP settings allow. Off keeps the helpdesk closed there.", GroupName = "General", Order = 60)]
    public bool AllowDirectLdap { get; set; }

    /// <summary>Lets the helpdesk reset passwords. Default: on.</summary>
    [Display(Name = "Reset passwords", GroupName = "What the helpdesk may do", Order = 100)]
    public bool AllowPasswordReset { get; set; } = true;

    /// <summary>Lets the helpdesk unlock accounts. Default: on.</summary>
    [Display(Name = "Unlock accounts", GroupName = "What the helpdesk may do", Order = 110)]
    public bool AllowUnlock { get; set; } = true;

    /// <summary>Lets the helpdesk clear a user's security answers so they can set new ones. Default: on.</summary>
    [Display(Name = "Clear security questions", Description = "For someone who forgot their answers; they set new ones in My profile.", GroupName = "What the helpdesk may do", Order = 120)]
    public bool AllowClearQuestions { get; set; } = true;

    /// <summary>Lets the helpdesk remove a user's authenticator app or passkeys, for example after a lost phone. Default: on.</summary>
    [Display(Name = "Reset authenticator apps and passkeys", Description = "For someone who lost their phone or security key; they set up a new app in My profile or while signing in, and add passkeys again in My profile.", GroupName = "What the helpdesk may do", Order = 130)]
    public bool AllowResetAuthenticator { get; set; } = true;

    /// <summary>Lets the helpdesk check callers with a code sent to their recovery email, which the caller reads back. Default: on.</summary>
    [Display(Name = "Code sent to their recovery email", Description = "SHIP emails a code to the user's recovery email and the caller reads it back.", GroupName = "Checking the caller", Order = 200)]
    public bool VerifyByEmailCode { get; set; } = true;

    /// <summary>Lets the helpdesk check callers with a code from their authenticator app. Default: on.</summary>
    [Display(Name = "Code from their authenticator app", GroupName = "Checking the caller", Order = 210)]
    public bool VerifyByAuthenticator { get; set; } = true;

    /// <summary>Lets the helpdesk check callers with their security questions; the helpdesk sees the questions, never the answers. Default: on.</summary>
    [Display(Name = "Their security questions", Description = "The helpdesk sees the questions and types what the caller answers. It never sees the stored answers.", GroupName = "Checking the caller", Order = 220)]
    public bool VerifyBySecurityQuestions { get; set; } = true;

    /// <summary>How the caller must be checked before a password reset. Default: <see cref="HelpdeskVerificationRule.AnyMethod"/>.</summary>
    [Display(Name = "Before a password reset", GroupName = "Checking the caller", Order = 230)]
    public HelpdeskVerificationRule PasswordResetVerification { get; set; } = HelpdeskVerificationRule.AnyMethod;

    /// <summary>How the caller must be checked before an unlock. Default: <see cref="HelpdeskVerificationRule.AnyMethod"/>.</summary>
    [Display(Name = "Before an unlock", GroupName = "Checking the caller", Order = 240)]
    public HelpdeskVerificationRule UnlockVerification { get; set; } = HelpdeskVerificationRule.AnyMethod;

    /// <summary>How the caller must be checked before clearing their security questions. Default: <see cref="HelpdeskVerificationRule.CodeOrAuthenticator"/>.</summary>
    [Display(Name = "Before clearing security questions", GroupName = "Checking the caller", Order = 250)]
    public HelpdeskVerificationRule ClearQuestionsVerification { get; set; } = HelpdeskVerificationRule.CodeOrAuthenticator;

    /// <summary>How the caller must be checked before removing their authenticator app or passkeys. Default: <see cref="HelpdeskVerificationRule.CodeOrAuthenticator"/>.</summary>
    [Display(Name = "Before resetting an authenticator app or passkeys", GroupName = "Checking the caller", Order = 260)]
    public HelpdeskVerificationRule ResetAuthenticatorVerification { get; set; } = HelpdeskVerificationRule.CodeOrAuthenticator;

    /// <summary>How long a passed check counts, for the helpdesk user who did it and that caller's account only. Default: 10 minutes.</summary>
    [Display(Name = "A check counts for", Description = "Only for the helpdesk user who did it, and only for that caller's account.", GroupName = "Checking the caller", Order = 270)]
    [Range(typeof(TimeSpan), "00:01:00", "01:00:00", ErrorMessage = "Choose between 1 minute and 1 hour.")]
    public TimeSpan VerificationLifetime { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>
    /// Lets the helpdesk email a user a one-time "set your password" link to their recovery email, so the user chooses their
    /// own password and the helpdesk never knows it. Links go to <c>Notifications:PortalAddress</c> (or the obsolete
    /// <see cref="SetPasswordLinkAddress"/>); without an address there are no links. Default: on.
    /// </summary>
    [Display(Name = "Set-password links", Description = "The helpdesk can email users a one-time link to choose their own password, so nobody else ever knows it. Links point to the portal address set under Notifications.", GroupName = "Password resets", Order = 300)]
    public bool AllowSetPasswordLink { get; set; } = true;

    /// <summary>
    /// Obsolete: links use <c>Notifications:PortalAddress</c>. When set, links still point here instead, so settings saved
    /// before keep working. Default: none.
    /// </summary>
    [Display(Name = "Address for set-password links (old setting)", Description = "No longer needed: links use the portal address under Notifications. Leave it empty; when it's set, links point here instead.", GroupName = "Password resets", Order = 305)]
    [MaxLength(512)]
    public string? SetPasswordLinkAddress { get; set; }

    /// <summary>How long a "set your password" link works. Default: 1 hour.</summary>
    [Display(Name = "Links work for", GroupName = "Password resets", Order = 310)]
    [Range(typeof(TimeSpan), "00:10:00", "1.00:00:00", ErrorMessage = "Choose between 10 minutes and 1 day.")]
    public TimeSpan SetPasswordLinkLifetime { get; set; } = TimeSpan.FromHours(1);

    /// <summary>Lets the helpdesk set a random password SHIP generates and shows once. Default: on.</summary>
    [Display(Name = "Generated passwords", Description = "SHIP picks a random password and shows it to the helpdesk once, to read to the caller.", GroupName = "Password resets", Order = 320)]
    public bool AllowGeneratedPassword { get; set; } = true;

    /// <summary>Lets the helpdesk type the new password themselves. Default: off.</summary>
    [Display(Name = "Typed passwords", Description = "The helpdesk types the new password. SHIP's password rules still apply.", GroupName = "Password resets", Order = 330)]
    public bool AllowTypedPassword { get; set; }

    /// <summary>A generated or typed password always has to be changed at the next sign-in. Default: on.</summary>
    [Display(Name = "Always make them change it at next sign-in", Description = "For generated and typed passwords. A link lets the user choose their own, so it doesn't apply there.", GroupName = "Password resets", Order = 340)]
    public bool RequireMustChange { get; set; } = true;

    /// <summary>The most actions (resets, unlocks and so on) one helpdesk user may take per hour. Default: 30.</summary>
    [Display(Name = "Actions per hour", Description = "For each helpdesk user.", GroupName = "Limits", Order = 400)]
    [Range(1, 1000)]
    public int MaxActionsPerHour { get; set; } = 30;

    /// <summary>The most caller checks (codes sent, codes and answers checked) one helpdesk user may make per hour. Default: 30.</summary>
    [Display(Name = "Caller checks per hour", Description = "Codes sent and codes or answers checked, for each helpdesk user.", GroupName = "Limits", Order = 410)]
    [Range(1, 1000)]
    public int MaxVerificationsPerHour { get; set; } = 30;

    /// <summary>The trimmed, non-blank helpdesk groups.</summary>
    public IReadOnlyList<string> GroupNames => [.. Groups.Where(group => !string.IsNullOrWhiteSpace(group)).Select(group => group.Trim())];

    /// <summary>The trimmed, non-blank scope OUs.</summary>
    public IReadOnlyList<string> Scope => [.. ScopeOus.Where(ou => !string.IsNullOrWhiteSpace(ou)).Select(ou => ou.Trim())];

    /// <summary>
    /// Where set-password links point, without a trailing slash: the obsolete <see cref="SetPasswordLinkAddress"/> when it's
    /// set, otherwise <paramref name="portal"/> (<c>Notifications:PortalAddress</c>). Null when links are off or there's no address.
    /// </summary>
    public string? LinkAddress(Uri? portal) =>
        !AllowSetPasswordLink ? null
        : !string.IsNullOrWhiteSpace(SetPasswordLinkAddress) ? SetPasswordLinkAddress.Trim().TrimEnd('/')
        : portal?.AbsoluteUri.TrimEnd('/');

    public bool Allows(HelpdeskAction action) => action switch
    {
        HelpdeskAction.ResetPassword => AllowPasswordReset,
        HelpdeskAction.Unlock => AllowUnlock,
        HelpdeskAction.ClearQuestions => AllowClearQuestions,
        HelpdeskAction.ResetAuthenticator or HelpdeskAction.RemovePasskeys => AllowResetAuthenticator,
        _ => false,
    };

    /// <summary>
    /// How the caller must be checked before <paramref name="action"/>. Only unlocking can do without a check; for the
    /// others <see cref="HelpdeskVerificationRule.NotNeeded"/> is refused when saving, and counts as any check if it gets here.
    /// </summary>
    public HelpdeskVerificationRule RuleFor(HelpdeskAction action)
    {
        // An action SHIP doesn't know asks for the strictest check.
        var rule = Enum.IsDefined(action) ? VerificationSettingValue(action) : HelpdeskVerificationRule.CodeOrAuthenticator;
        return rule == HelpdeskVerificationRule.NotNeeded && action != HelpdeskAction.Unlock ? HelpdeskVerificationRule.AnyMethod : rule;
    }

    /// <summary>Unlocking is the one action that doesn't need a recent sign-in.</summary>
    public static bool NeedsRecentSignIn(HelpdeskAction action) => action != HelpdeskAction.Unlock;

    /// <summary>Whether the policy turns <paramref name="method"/> on at all.</summary>
    public bool Offers(HelpdeskVerificationMethod method) => method switch
    {
        HelpdeskVerificationMethod.EmailCode => VerifyByEmailCode,
        HelpdeskVerificationMethod.Authenticator => VerifyByAuthenticator,
        HelpdeskVerificationMethod.SecurityQuestions => VerifyBySecurityQuestions,
        _ => false,
    };

    /// <summary>The methods that count for <paramref name="action"/>; empty when it needs no check.</summary>
    public IReadOnlyList<HelpdeskVerificationMethod> AcceptedFor(HelpdeskAction action) => RuleFor(action) switch
    {
        HelpdeskVerificationRule.NotNeeded => [],
        HelpdeskVerificationRule.CodeOrAuthenticator =>
            [.. new[] { HelpdeskVerificationMethod.EmailCode, HelpdeskVerificationMethod.Authenticator }.Where(Offers)],
        _ => [.. new[] { HelpdeskVerificationMethod.EmailCode, HelpdeskVerificationMethod.Authenticator, HelpdeskVerificationMethod.SecurityQuestions }.Where(Offers)],
    };

    /// <summary>Whether a method is worth offering: on, and it counts for at least one action the helpdesk may take.</summary>
    public bool Uses(HelpdeskVerificationMethod method) =>
        Enum.GetValues<HelpdeskAction>().Any(action => Allows(action) && AcceptedFor(action).Contains(method));

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (Groups.Any(string.IsNullOrWhiteSpace))
        {
            yield return new ValidationResult("Remove the empty group.", [nameof(Groups)]);
        }

        if (ScopeOus.Any(string.IsNullOrWhiteSpace))
        {
            yield return new ValidationResult("Remove the empty OU.", [nameof(ScopeOus)]);
        }

        if (ProfileFields.FirstOrDefault(name => name is not null && !FieldLabels.ContainsKey(name.Trim())) is { } unknown)
        {
            yield return new ValidationResult(
                $"{unknown.Trim()} can't be shown to the helpdesk. Choose from {string.Join(", ", FieldLabels.Keys)}.", [nameof(ProfileFields)]);
        }
        else if (ProfileFields.Any(name => name is null))
        {
            yield return new ValidationResult("Remove the empty field.", [nameof(ProfileFields)]);
        }

        foreach (var action in OwnSettings.Where(action => action != HelpdeskAction.Unlock && VerificationSettingValue(action) == HelpdeskVerificationRule.NotNeeded))
        {
            yield return new ValidationResult("Only unlocking can be done without checking the caller.", [VerificationSetting(action)]);
        }

        if (SetPasswordLinkAddress is { Length: > 0 } address && !IsSiteAddress(address))
        {
            yield return new ValidationResult(
                "Enter the address people open SHIP at, starting with https://, for example https://passwords.example.com.", [nameof(SetPasswordLinkAddress)]);
        }

        if (!Enabled)
        {
            yield break;
        }

        if (GroupNames.Count == 0)
        {
            yield return new ValidationResult("Choose at least one helpdesk group.", [nameof(Groups)]);
        }

        if (Scope.Count == 0)
        {
            yield return new ValidationResult("Choose the OUs the helpdesk helps.", [nameof(ScopeOus)]);
        }

        if (!Enum.GetValues<HelpdeskAction>().Any(Allows))
        {
            yield return new ValidationResult("Allow at least one action.", [nameof(AllowPasswordReset)]);
        }

        foreach (var action in OwnSettings.Where(action => Allows(action) && RuleFor(action) != HelpdeskVerificationRule.NotNeeded && AcceptedFor(action).Count == 0))
        {
            yield return new ValidationResult(
                RuleFor(action) == HelpdeskVerificationRule.CodeOrAuthenticator
                    ? "This needs a code by email or from an authenticator app, but both are turned off."
                    : "This needs a check of the caller, but every way of checking is turned off.",
                [VerificationSetting(action)]);
        }

        if (AllowPasswordReset && !AllowSetPasswordLink && !AllowGeneratedPassword && !AllowTypedPassword)
        {
            yield return new ValidationResult(
                "Password resets need a way to reach the user: set-password links, generated passwords or typed passwords.", [nameof(AllowGeneratedPassword)]);
        }
    }

    // Removing passkeys goes by the authenticator reset's settings, so it's checked (and reported) once, as that.
    private static IEnumerable<HelpdeskAction> OwnSettings => Enum.GetValues<HelpdeskAction>().Where(action => action != HelpdeskAction.RemovePasskeys);

    private HelpdeskVerificationRule VerificationSettingValue(HelpdeskAction action) => action switch
    {
        HelpdeskAction.ResetPassword => PasswordResetVerification,
        HelpdeskAction.Unlock => UnlockVerification,
        HelpdeskAction.ClearQuestions => ClearQuestionsVerification,
        _ => ResetAuthenticatorVerification,
    };

    private static string VerificationSetting(HelpdeskAction action) => action switch
    {
        HelpdeskAction.ResetPassword => nameof(PasswordResetVerification),
        HelpdeskAction.Unlock => nameof(UnlockVerification),
        HelpdeskAction.ClearQuestions => nameof(ClearQuestionsVerification),
        _ => nameof(ResetAuthenticatorVerification),
    };

    /// <summary>An absolute https address with no query, fragment or user name; plain http only for this machine (testing).</summary>
    internal static bool IsSiteAddress(string address)
    {
        var text = address.Trim();
        return !text.Any(char.IsWhiteSpace) && !text.Contains('#', StringComparison.Ordinal) && !text.Contains('?', StringComparison.Ordinal) &&
               Uri.TryCreate(text, UriKind.Absolute, out var uri) &&
               (uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback)) &&
               string.IsNullOrEmpty(uri.UserInfo);
    }
}
