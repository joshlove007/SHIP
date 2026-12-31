using Ship.Broker.Core.Settings;
using Ship.Core.Directory;

namespace Ship.Broker.Core;

/// <summary>
/// Which OU and group hold the app accounts, by objectGUID, as recorded in policy.json's <c>AppAccounts</c> section. Read as
/// written, so a problem in another section can't switch the refusal off; a value here that can't be read refuses every
/// account rather than letting an app account in.
/// </summary>
public sealed class AppAccountRecords(BrokerPolicyDocument document)
{
    public (bool Readable, Guid? Ou, Guid? Group) Read()
    {
        ArgumentNullException.ThrowIfNull(document);
        var written = new WrittenPolicy(document.Configuration);
        var ou = Id(written.Setting(AppAccountsPolicy.SectionName, nameof(AppAccountsPolicy.Ou)), out var ouReadable);
        var group = Id(written.Setting(AppAccountsPolicy.SectionName, nameof(AppAccountsPolicy.Group)), out var groupReadable);
        return (ouReadable && groupReadable, ou, group);
    }

    /// <summary>
    /// Whether the account at <paramref name="distinguishedName"/>, a member of <paramref name="memberOf"/>, is an app account.
    /// </summary>
    /// <param name="distinguishedName">The account's DN.</param>
    /// <param name="memberOf">The DNs of the groups it's directly in.</param>
    /// <param name="dnOf">The DN of the object with an objectGUID now, or null when there's none.</param>
    public bool IsAppAccount(string distinguishedName, IReadOnlyCollection<string> memberOf, Func<Guid, string?> dnOf)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        ArgumentNullException.ThrowIfNull(memberOf);
        ArgumentNullException.ThrowIfNull(dnOf);
        var (readable, ou, group) = Read();
        return !readable || Matches(ou, group, distinguishedName, memberOf, dnOf);
    }

    /// <summary>
    /// <see cref="IsAppAccount"/> for one pass over many accounts, with the record read once and each DN looked up once, so a record
    /// edited halfway through can't change the answer for those still to come. Null when the record can't be read: a list must then
    /// be refused, not sent with everyone taken for an app's account.
    /// </summary>
    public Func<string, IReadOnlyCollection<string>, bool>? ForOnePass(Func<Guid, string?> dnOf)
    {
        ArgumentNullException.ThrowIfNull(dnOf);
        var (readable, ou, group) = Read();
        if (!readable)
        {
            return null;
        }

        var found = new Dictionary<Guid, string?>();
        string? Once(Guid id) => found.TryGetValue(id, out var known) ? known : found[id] = dnOf(id);
        return (distinguishedName, memberOf) => Matches(ou, group, distinguishedName, memberOf, Once);
    }

    private static bool Matches(Guid? ou, Guid? group, string distinguishedName, IReadOnlyCollection<string> memberOf, Func<Guid, string?> dnOf)
    {
        if (ou is { } container && dnOf(container) is { } ouDn && LdapDn.IsWithin(distinguishedName, ouDn))
        {
            return true;
        }

        return group is { } readers && dnOf(readers) is { } groupDn &&
               memberOf.Any(dn => LdapDn.IsWithin(dn, groupDn) && LdapDn.IsWithin(groupDn, dn));
    }

    private static Guid? Id(WrittenSetting setting, out bool readable)
    {
        readable = !setting.Malformed;
        if (string.IsNullOrWhiteSpace(setting.Text))
        {
            return null;
        }

        if (Guid.TryParse(setting.Text, out var id))
        {
            return id;
        }

        readable = false;
        return null;
    }
}
