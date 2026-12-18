using Ship.Channel;

namespace Ship.Broker.Core;

/// <summary>A directory account as the broker sees it before deciding anything.</summary>
public sealed record DirectoryAccount(
    string Sid,
    string SamAccountName,
    string UserPrincipalName,
    string DisplayName,
    string DistinguishedName,
    bool IsEnabled)
{
    public AccountSummary ToSummary() => new(Sid, SamAccountName, UserPrincipalName, DisplayName);
}

public enum PasswordChangeOutcome
{
    Changed,
    WrongCurrentPassword,
    /// <summary>The current password was right but the new one breaks a rule (length, complexity, history, minimum age).</summary>
    Rejected,
    /// <summary>The account may not change its password (for example "user cannot change password").</summary>
    Denied,
}

public enum PasswordCheck
{
    Invalid,
    Valid,
    ChangeRequired,
}

/// <summary>The directory operations the broker performs. On a domain controller this is Active Directory.</summary>
public interface IAccountDirectory
{
    /// <summary>Finds a user by sAMAccountName or userPrincipalName. Returns null unless exactly one person matches.</summary>
    Task<DirectoryAccount?> FindByLoginAsync(string login, CancellationToken cancellationToken);

    Task<DirectoryAccount?> FindBySidAsync(string sid, CancellationToken cancellationToken);

    Task<PasswordCheck> CheckPasswordAsync(DirectoryAccount account, string password, CancellationToken cancellationToken);

    /// <summary>Reads the account's own entry while acting as that user, so the directory's permissions apply.</summary>
    Task<UserProfile> ReadProfileAsUserAsync(DirectoryAccount account, CancellationToken cancellationToken);

    /// <summary>Changes a password the way a user does at Ctrl+Alt+Del: it needs the current one, and the domain's rules apply.</summary>
    Task<PasswordChangeOutcome> ChangePasswordAsync(DirectoryAccount account, string currentPassword, string newPassword, CancellationToken cancellationToken);

    Task<PasswordPolicy> GetPasswordPolicyAsync(CancellationToken cancellationToken);
}
