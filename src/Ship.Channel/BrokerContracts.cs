namespace Ship.Channel;

/// <summary>Who a session belongs to. The SID identifies the account; the names are for display.</summary>
public sealed record AccountSummary(string Sid, string SamAccountName, string UserPrincipalName, string DisplayName);

/// <summary>
/// Payload of <see cref="BrokerOperations.SignInWithPassword"/>. The portal session id ties the issued ticket to one
/// browser session.
/// </summary>
public sealed record PasswordSignInRequest(string Username, string Password, string PortalSessionId)
{
    // Records print every property by default; the password must never reach a log line.
    public override string ToString() => $"{nameof(PasswordSignInRequest)} {{ Username = {Username} }}";
}

public sealed record SignInResult(string Ticket, DateTimeOffset ExpiresAt, AccountSummary Account);

/// <summary>Proof of a signed-in user: the broker-issued ticket and the portal session it was issued for.</summary>
public sealed record SessionRequest(string Ticket, string PortalSessionId)
{
    public override string ToString() => nameof(SessionRequest);
}

/// <summary>A user's own directory entry, read by the broker as that user.</summary>
public sealed record UserProfile(
    AccountSummary Account,
    string DistinguishedName,
    string? GivenName,
    string? Surname,
    string? Initials,
    string? Mail,
    string? RecoveryEmail,
    string? Mobile,
    string? Title,
    string? Department,
    string? Company,
    IReadOnlyList<string> Groups,
    DateTimeOffset? PasswordLastSet,
    DateTimeOffset? PasswordExpires,
    bool PasswordNeverExpires,
    bool PasswordMustChange,
    string? PhotoDataUrl);
