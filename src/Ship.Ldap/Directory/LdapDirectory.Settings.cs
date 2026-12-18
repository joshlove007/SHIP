using System.Text.RegularExpressions;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Settings;
using Ship.Channel;
using Ship.Ldap.Client;

namespace Ship.Ldap.Directory;

// The Settings area's pickers (OUs and containers, groups, attributes), read with the service account. The filter comes from
// Ship.Broker.Core. OpenLDAP has no attributeSchema entries, so its attributes come from the subschema entry, and its groups
// are named by DN (it has no sAMAccountName).
internal sealed partial class LdapDirectory : ISettingsDirectory
{
    public Task<IReadOnlyList<SettingsDirectoryEntry>> SearchAsync(DirectoryAccount admin, SettingsDirectorySearch search, CancellationToken cancellationToken) =>
        AsServiceAccount<IReadOnlyList<SettingsDirectoryEntry>>(async session =>
        {
            if (search.Kind == SettingsDirectoryKind.Attribute)
            {
                return _ad ? await SearchAttributeSchemaAsync(session, search, cancellationToken) : await SearchSubschemaAsync(session, search, cancellationToken);
            }

            string[] attributes = search.Kind == SettingsDirectoryKind.Group
                ? ["name", "cn", "sAMAccountName", "description"]
                : ["name", "ou", "cn"];
            if (!_ad)
            {
                attributes = [.. attributes.Where(name => name is not ("name" or "sAMAccountName"))];
            }

            var filter = await FilterAsync(session, search.LdapFilter, cancellationToken);
            var entries = await session.SearchAsync(BaseDn, LdapScope.Subtree, filter, attributes, search.MaxResults + 1, cancellationToken);
            return [.. entries.Select(entry => ToPickerEntry(search.Kind, entry)).OrderBy(entry => entry.Label, StringComparer.CurrentCultureIgnoreCase)];
        }, cancellationToken);

    private SettingsDirectoryEntry ToPickerEntry(SettingsDirectoryKind kind, LdapEntry entry)
    {
        var name = entry.Text("name") ?? entry.Text("ou") ?? entry.Text("cn") ?? entry.DistinguishedName;
        return kind == SettingsDirectoryKind.Group
            ? new SettingsDirectoryEntry(_ad ? entry.Text("sAMAccountName") ?? entry.DistinguishedName : entry.DistinguishedName, name,
                entry.Text("description") ?? AdminDirectoryText.ContainerPath(entry.DistinguishedName))
            : new SettingsDirectoryEntry(entry.DistinguishedName, name, AdminDirectoryText.ContainerPath(entry.DistinguishedName));
    }

    private static async Task<IReadOnlyList<SettingsDirectoryEntry>> SearchAttributeSchemaAsync(ILdapSession session, SettingsDirectorySearch search, CancellationToken cancellationToken)
    {
        var root = await ReadAsync(session, string.Empty, "(objectClass=*)", ["schemaNamingContext"], cancellationToken);
        var schema = root?.Text("schemaNamingContext") ?? throw new InvalidOperationException("The directory didn't report its schema naming context.");
        var entries = await session.SearchAsync(schema, LdapScope.Subtree, search.LdapFilter, ["lDAPDisplayName", "cn"], search.MaxResults + 1, cancellationToken);
        return [.. entries
            .Select(entry => new SettingsDirectoryEntry(entry.Text("lDAPDisplayName") ?? string.Empty, entry.Text("lDAPDisplayName") ?? string.Empty, entry.Text("cn")))
            .OrderBy(entry => entry.Label, StringComparer.CurrentCultureIgnoreCase)];
    }

    /// <summary>OpenLDAP: attribute names from the subschema entry's attributeTypes, matched on the picker's text.</summary>
    private static async Task<IReadOnlyList<SettingsDirectoryEntry>> SearchSubschemaAsync(ILdapSession session, SettingsDirectorySearch search, CancellationToken cancellationToken)
    {
        var root = await ReadAsync(session, string.Empty, "(objectClass=*)", ["subschemaSubentry"], cancellationToken);
        var subschema = root?.Text("subschemaSubentry") ?? "cn=Subschema";
        var entry = await ReadAsync(session, subschema, "(objectClass=subschema)", ["attributeTypes"], cancellationToken);
        var text = search.Text.Trim();
        return [.. (entry?.Texts("attributeTypes") ?? [])
            .Select(definition => AttributeTypeName().Match(definition))
            .Where(match => match.Success)
            .Select(match => match.Groups[1].Value)
            .Where(name => text.Length == 0 || name.Contains(text, StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Order(StringComparer.OrdinalIgnoreCase)
            .Take(search.MaxResults + 1)
            .Select(name => new SettingsDirectoryEntry(name, name))];
    }

    // "( 2.5.4.3 NAME ( 'cn' 'commonName' ) ..." or "( ... NAME 'mail' ...": the first name.
    [GeneratedRegex(@"\bNAME\s+\(?\s*'([A-Za-z][A-Za-z0-9-]*)'", RegexOptions.CultureInvariant)]
    private static partial Regex AttributeTypeName();
}
