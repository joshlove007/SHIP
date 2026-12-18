namespace Ship.Broker.Core.Entra;

/// <summary>The directory calls Entra sign-in needs on top of <see cref="IAccountDirectory"/> (which finds accounts by SID).</summary>
public interface IEntraDirectory
{
    /// <summary>The one user whose userPrincipalName is exactly <paramref name="userPrincipalName"/> (not the sAMAccountName), or null.</summary>
    Task<DirectoryAccount?> FindByUserPrincipalNameAsync(string userPrincipalName, CancellationToken cancellationToken);

    /// <summary>The account's expiry, lockout, password state and group memberships, or null when they couldn't be read.</summary>
    Task<EntraAccountState?> GetAccountStateAsync(DirectoryAccount account, CancellationToken cancellationToken);

    /// <summary>
    /// Whether <paramref name="account"/> is a member of <paramref name="group"/> (sAMAccountName or DN), including through
    /// nested groups.
    /// </summary>
    Task<bool> IsMemberOfGroupAsync(DirectoryAccount account, string group, CancellationToken cancellationToken);
}