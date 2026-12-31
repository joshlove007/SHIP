using Ship.Broker.Core;
using Ship.Broker.Core.DirectoryText;
using Ship.Core.Directory;
using Ship.Ldap.Client;

namespace Ship.Ldap.Directory;

// The app accounts OU and group, for direct LDAP mode and the Linux broker: found by objectGUID (entryUUID) with the service
// account, so the accounts "Connect an app" makes are refused at sign-in there too.
internal sealed partial class LdapDirectory : IAppAccountDirectory
{
    public Task<string?> FindDnAsync(Guid id, CancellationToken cancellationToken) =>
        AsServiceAccount(session => DnOfAsync(session, id, cancellationToken), cancellationToken);

    public Task<bool> AnyByNameAsync(CancellationToken cancellationToken) => AsServiceAccount(async session =>
        await ReadAsync(session, $"OU={AppAccounts.OuName},{BaseDn}", "(objectClass=organizationalUnit)", ["objectClass"], cancellationToken) is not null ||
        (await session.SearchAsync(BaseDn, LdapScope.Subtree, $"(&{GroupsFilter}(cn={LdapFilter.Escape(AppAccounts.GroupName)}))", ["cn"], 100, cancellationToken)).Count > 0,
        cancellationToken);

    // A search that fails throws, so it never reads as "not there".
    private async Task<string?> DnOfAsync(ILdapSession session, Guid id, CancellationToken cancellationToken) =>
        (await FindOneAsync(session, IdFilter(id), IdentityAttributes, cancellationToken))?.DistinguishedName;

    /// <summary><see cref="ToAccount"/>, with whether it's an app account: every account SHIP may sign in comes from here.</summary>
    private async Task<DirectoryAccount> ToSignInAccountAsync(ILdapSession session, LdapEntry entry, CancellationToken cancellationToken)
    {
        var account = ToAccount(entry);
        var (_, ou, group) = _appAccounts.Read();
        var ouDn = ou is { } o ? await DnOfAsync(session, o, cancellationToken) : null;
        var groupDn = group is { } g ? await DnOfAsync(session, g, cancellationToken) : null;

        // Asked of the group itself: OpenLDAP may not keep memberOf.
        List<string> memberOf = [];
        if (groupDn is not null)
        {
            var dn = LdapFilter.Escape(entry.DistinguishedName);
            var filter = _ad ? $"(member={dn})" : $"(|(member={dn})(uniqueMember={dn}))";
            if (await ReadAsync(session, groupDn, filter, ["objectClass"], cancellationToken) is not null)
            {
                memberOf.Add(groupDn);
            }
        }

        return account with { IsAppAccount = _appAccounts.IsAppAccount(account.DistinguishedName, memberOf, id => id == ou ? ouDn : groupDn) };
    }
}
