namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// The directory calls only the helpdesk needs. Reading and changing one user goes through <see cref="Admin.IAdminDirectory"/>
/// (as the helpdesk user), and protection checks through <see cref="Recovery.IRecoveryDirectory"/> (as the broker, which can
/// read group membership even of a locked-out account).
/// </summary>
public interface IHelpdeskDirectory
{
    /// <summary>
    /// True where reads and changes run as the signed-in helpdesk user (S4U on a domain controller), so Active Directory's
    /// delegation decides. False in direct LDAP mode, where they use the service account's rights.
    /// </summary>
    bool ActsAsUser { get; }

    /// <summary>
    /// Users matching <see cref="HelpdeskSearch.LdapFilter"/> under each of <see cref="HelpdeskSearch.Bases"/> (sub-OUs included),
    /// read as <paramref name="helpdesk"/>. Stops after <see cref="HelpdeskSearch.SizeLimit"/> users that
    /// <see cref="HelpdeskSearch.Accepts"/> lets through, or after looking at <see cref="HelpdeskSearch.MaxScanned"/> in all.
    /// Bases outside the domain's naming context, missing or unreadable, give nothing.
    /// </summary>
    Task<HelpdeskSearchHits> SearchUsersAsync(DirectoryAccount helpdesk, HelpdeskSearch search, CancellationToken cancellationToken);
}
