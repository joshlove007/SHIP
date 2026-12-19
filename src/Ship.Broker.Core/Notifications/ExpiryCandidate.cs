namespace Ship.Broker.Core.Notifications;

/// <summary>What a reminder needs to know about one account, read without deciding anything.</summary>
/// <param name="PasswordLastSet">When the password was set; null when it isn't known.</param>
/// <param name="PasswordExpires">When it expires (msDS-UserPasswordExpiryTimeComputed in Active Directory, so fine-grained policies count); null when it doesn't or isn't known.</param>
/// <param name="NeverExpires">"Password never expires" is set, or the domain's policy has no maximum age.</param>
/// <param name="MustChange">It must be changed at the next sign-in.</param>
/// <param name="SmartcardRequired">"Smart card is required for interactive logon" is set, or the account's flags couldn't be read.</param>
/// <param name="GroupSids">Every group the account is in, nested ones included; null when not asked for or they couldn't be read.</param>
public sealed record ExpiryCandidate(
    DirectoryAccount Account,
    DateTimeOffset? PasswordLastSet,
    DateTimeOffset? PasswordExpires,
    bool NeverExpires,
    bool MustChange,
    bool SmartcardRequired,
    string? RecoveryEmail,
    string? Mail,
    IReadOnlyList<string>? GroupSids = null);
