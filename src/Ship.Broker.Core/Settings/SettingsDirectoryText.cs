using Ship.Broker.Core.DirectoryText;
using Ship.Channel;

namespace Ship.Broker.Core.Settings;

/// <summary>LDAP filters for the Settings area's pickers.</summary>
public static class SettingsDirectoryText
{
    /// <summary>The filter for a picker's search box: a substring match on the name, escaped.</summary>
    public static string Filter(SettingsDirectoryKind kind, string? text)
    {
        var value = string.IsNullOrWhiteSpace(text) ? null : LdapFilter.Escape(text.Trim());
        return kind switch
        {
            SettingsDirectoryKind.Container => value is null
                ? "(|(objectClass=organizationalUnit)(objectClass=container))"
                : $"(&(|(objectClass=organizationalUnit)(objectClass=container))(name=*{value}*))",
            SettingsDirectoryKind.Group => value is null
                ? "(objectCategory=group)"
                : $"(&(objectCategory=group)(|(name=*{value}*)(sAMAccountName=*{value}*)))",
            SettingsDirectoryKind.Attribute => value is null
                ? "(objectClass=attributeSchema)"
                : $"(&(objectClass=attributeSchema)(lDAPDisplayName=*{value}*))",
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };
    }
}
