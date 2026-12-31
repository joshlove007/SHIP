using System.ComponentModel.DataAnnotations;

namespace Ship.Channel;

// The suite standard "Confirm it's you": one switch with a number of hours, and a choice for each group of actions.

/// <summary>A group of sensitive actions.</summary>
public enum ConfirmGroup
{
    PasswordResets,
    Accounts,
    ProtectedAccounts,
    TrustSettings,
    TakeoverSettings,
    Secrets,
    AppSecrets,
    Helpdesk,
    Family,
    AccountSecurity,
}

/// <summary>What one group does. Strongest first: Every time, Follow the setting, Don't ask.</summary>
public enum ConfirmChoice
{
    [Display(Name = "Follow the setting")]
    Follow,

    [Display(Name = "Every time")]
    EveryTime,

    [Display(Name = "Don't ask")]
    DontAsk,
}

public static class ConfirmGroups
{
    /// <summary>The group saving a Settings section belongs to: who SHIP trusts, takeover risks, or an ordinary change.</summary>
    public static ConfirmGroup ForSection(string? section) =>
        section is null ? ConfirmGroup.Accounts
        : Trust.Contains(section, StringComparer.OrdinalIgnoreCase) ? ConfirmGroup.TrustSettings
        : Takeover.Contains(section, StringComparer.OrdinalIgnoreCase) ? ConfirmGroup.TakeoverSettings
        : ConfirmGroup.Accounts;

    private static readonly string[] Trust = ["Admin", "EntraSignIn", "Dock", "OidcClients", "DirectLdap", "AuditForwarding"];

    private static readonly string[] Takeover =
    [
        "Mail", "MailTemplates", "PushChannels", "Notifications", "Recovery", "SecurityQuestions", "Authenticator", "Helpdesk", "Family",
        "Registration", "Profile",
    ];
}
