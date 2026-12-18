namespace Ship.Broker.Core.Recovery;

/// <summary>Directory calls for forgotten passwords. They run with the broker's own rights, so the caller checks eligibility first.</summary>
public interface IRecoveryDirectory
{
    /// <summary>
    /// The AD DNS domain, whose suffix the lookups below drop (<see cref="DirectoryText.LoginName.LookupKey"/>), so decoy
    /// questions treat spellings of a name exactly as the lookup does.
    /// </summary>
    string? DomainName { get; }

    /// <summary>Finds a user by sAMAccountName or userPrincipalName, like <see cref="IAccountDirectory.FindByLoginAsync"/>.</summary>
    Task<RecoveryAccount?> FindRecoveryAccountAsync(string login, CancellationToken cancellationToken);

    Task<RecoveryAccount?> FindRecoveryAccountBySidAsync(string sid, CancellationToken cancellationToken);

    /// <summary>Sets a new password without knowing the old one. The domain's length, complexity and history rules still apply.</summary>
    Task<PasswordResetOutcome> ResetPasswordAsync(DirectoryAccount account, string newPassword, CancellationToken cancellationToken);

    /// <summary>Clears a lockout.</summary>
    Task UnlockAsync(DirectoryAccount account, CancellationToken cancellationToken);

    /// <summary>The SID of a group named by sAMAccountName or distinguished name (from a recovery profile), or null when there's no such group.</summary>
    Task<string?> FindGroupSidAsync(string group, CancellationToken cancellationToken);
}
