using System.DirectoryServices.Protocols;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker;

// The Settings area's pickers (OUs and containers, groups, schema attributes). Everything runs as the signed-in admin
// (S4U), so the admin only sees what Active Directory lets them read. The filter comes from Ship.Broker.Core.
internal sealed partial class ActiveDirectory : ISettingsDirectory
{
    private static readonly string[] AttributePickerAttributes = ["lDAPDisplayName", "cn"];
    private static readonly string[] GroupPickerAttributes = ["name", "sAMAccountName", "description"];
    private static readonly string[] ContainerPickerAttributes = ["name"];

    private Lazy<string>? _schemaDn;

    public Task<IReadOnlyList<SettingsDirectoryEntry>> SearchAsync(DirectoryAccount admin, SettingsDirectorySearch search, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser<IReadOnlyList<SettingsDirectoryEntry>>(admin, connection =>
        {
            var (baseDn, attributes) = search.Kind switch
            {
                SettingsDirectoryKind.Attribute => (SchemaDn(), AttributePickerAttributes),
                SettingsDirectoryKind.Group => (_baseDn.Value, GroupPickerAttributes),
                _ => (_baseDn.Value, ContainerPickerAttributes),
            };
            var request = new SearchRequest(baseDn, search.LdapFilter, SearchScope.Subtree, attributes) { SizeLimit = search.MaxResults + 1 };
            SearchResponse response;
            try
            {
                response = (SearchResponse)connection.SendRequest(request);
            }
            catch (DirectoryOperationException ex) when (ex.Response is SearchResponse { ResultCode: ResultCode.SizeLimitExceeded } partial)
            {
                response = partial;
            }

            return [.. response.Entries.Cast<SearchResultEntry>().Select(entry => ToPickerEntry(search.Kind, entry)).OrderBy(entry => entry.Label, StringComparer.CurrentCultureIgnoreCase)];
        }), cancellationToken);

    private static SettingsDirectoryEntry ToPickerEntry(SettingsDirectoryKind kind, SearchResultEntry entry) => kind switch
    {
        SettingsDirectoryKind.Attribute => new SettingsDirectoryEntry(Text(entry, "lDAPDisplayName") ?? string.Empty, Text(entry, "lDAPDisplayName") ?? string.Empty, Text(entry, "cn")),
        SettingsDirectoryKind.Group => new SettingsDirectoryEntry(
            Text(entry, "sAMAccountName") ?? entry.DistinguishedName,
            Text(entry, "name") ?? entry.DistinguishedName,
            Text(entry, "description") ?? AdminDirectoryText.ContainerPath(entry.DistinguishedName)),
        _ => new SettingsDirectoryEntry(entry.DistinguishedName, Text(entry, "name") ?? entry.DistinguishedName, AdminDirectoryText.ContainerPath(entry.DistinguishedName)),
    };

    private string SchemaDn()
    {
        _schemaDn ??= new Lazy<string>(() => AsBroker(connection =>
        {
            var response = (SearchResponse)connection.SendRequest(new SearchRequest(null, "(objectClass=*)", SearchScope.Base, "schemaNamingContext"));
            return Text(response.Entries[0], "schemaNamingContext") ?? throw new InvalidOperationException("The DC didn't report its schema naming context.");
        }), LazyThreadSafetyMode.PublicationOnly);
        return _schemaDn.Value;
    }
}
