namespace Ship.Broker.Core.Recovery;

/// <summary>Directory calls for forgotten passwords. They run with the broker's own rights, so the caller checks eligibility first.</summary>
public interface IRecoveryDirectory
{
    /// <summary>
    /// The UPN suffixes the lookups below treat as the directory's own (<see cref="DirectoryText.LoginName.LookupKey"/>):
    /// the AD DNS domain, the forest's alternate UPN suffixes and the registration suffix. Decoy questions use the same
    /// set, so they treat spellings of a name exactly as the lookup does. Never fails: if the forest's list can't be read,
    /// the rest is returned.
    /// </summary>
    Task<IReadOnlyList<string>> GetUpnSuffixesAsync(CancellationToken cancellationToken);

    /// <summary>Finds a user by sAMAccountName or userPrincipalName, like <see cref="IAccountDirectory.FindByLoginAsync"/>.</summary>
    Task<RecoveryAccount?> FindRecoveryAccountAsync(string login, CancellationToken cancellationToken);

    Task<RecoveryAccount?> FindRecoveryAccountBySidAsync(string sid, CancellationToken cancellationToken);

    /// <summary>
    /// Users with <paramref name="address"/> among their recovery email values (an exact, case-insensitive match), at most
    /// <paramref name="limit"/> of them, and whether the directory had more entries than that (counted before any are left
    /// out). A list cut short holds no accounts, so nothing more is read for it. For "Forgot your username?"; the caller
    /// decides who may get a reminder.
    /// </summary>
    Task<RecoveryEmailMatches> FindRecoveryAccountsByEmailAsync(string address, int limit, CancellationToken cancellationToken);

    /// <summary>Sets a new password without knowing the old one. The domain's length, complexity and history rules still apply.</summary>
    Task<PasswordResetOutcome> ResetPasswordAsync(DirectoryAccount account, string newPassword, CancellationToken cancellationToken);

    /// <summary>Clears a lockout.</summary>
    Task UnlockAsync(DirectoryAccount account, CancellationToken cancellationToken);

    /// <summary>The SID of a group named by sAMAccountName or distinguished name (from a recovery profile), or null when there's no such group.</summary>
    Task<string?> FindGroupSidAsync(string group, CancellationToken cancellationToken);
}
