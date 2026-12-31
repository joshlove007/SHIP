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
        : TrustSections.Contains(section, StringComparer.OrdinalIgnoreCase) ? ConfirmGroup.TrustSettings
        : TakeoverSections.Contains(section, StringComparer.OrdinalIgnoreCase) ? ConfirmGroup.TakeoverSettings
        : ConfirmGroup.Accounts;

    // Every Settings section is in exactly one of these three lists; a test fails for one that's in none.

    /// <summary>Sections that decide who SHIP trusts.</summary>
    public static IReadOnlyList<string> TrustSections { get; } =
        ["Admin", "EntraSignIn", "Dock", "OidcClients", "DirectLdap", "AuditForwarding", "AdminAlerts", "Backup", "BrokerUpdates"];

    /// <summary>Sections that could be used to take over an account.</summary>
    public static IReadOnlyList<string> TakeoverSections { get; } =
    [
        "Mail", "MailTemplates", "PushChannels", "Notifications", "Recovery", "SecurityQuestions", "Authenticator", "Passkeys",
        "Helpdesk", "Family", "Registration", "Profile",
    ];

    /// <summary>Sections whose changes are ordinary ones.</summary>
    public static IReadOnlyList<string> OrdinarySections { get; } =
    [
        "AdminTemplates", "AdminDelegation", "AdminLifecycle", "AdminLockout", "AppAccounts", "AppTiles", "History", "Cleanup",
        "ImportExport", "PasswordPolicies", "PasswordRules", "People", "ProofOfWork", "Queries", "RecycleBin", "Reports",
        "SecureAccount", "Sessions",
    ];
}
