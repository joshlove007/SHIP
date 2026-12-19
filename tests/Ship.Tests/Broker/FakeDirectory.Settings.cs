using Ship.Broker.Core;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Tests.Broker;

// The Settings area's pickers: a few OUs, groups and schema attributes, with each search recorded per admin.
internal sealed partial class FakeDirectory : ISettingsDirectory
{
    private static readonly SettingsDirectoryEntry[] Containers =
    [
        new("OU=Staff,DC=example,DC=test", "Staff", "example.test/Staff"),
        new("OU=Registered,DC=example,DC=test", "Registered", "example.test/Registered"),
        new("OU=Family,OU=People,DC=example,DC=test", "Family", "example.test/People/Family"),
        new("CN=Users,DC=example,DC=test", "Users", "example.test/Users"),
    ];

    private static readonly SettingsDirectoryEntry[] Groups =
    [
        new(AdminGroup, AdminGroup, "Directory admins"),
        new("Domain Admins", "Domain Admins", "Designated administrators of the domain"),
        new("Staff", "Staff", "example.test/Groups"),
        new("Domain Users", "Domain Users", "All domain users"),
    ];

    private static readonly SettingsDirectoryEntry[] Attributes =
    [
        new("mobile", "mobile", "Phone-Mobile-Primary"),
        new("otherMailbox", "otherMailbox", "E-mail-Addresses"),
        new("telephoneNumber", "telephoneNumber", "Telephone-Number"),
        new("jpegPhoto", "jpegPhoto", "jpegPhoto"),
        new("thumbnailPhoto", "thumbnailPhoto", "Picture"),
    ];

    public SettingsDirectorySearch? LastSettingsSearch { get; private set; }

    public Task<IReadOnlyList<SettingsDirectoryEntry>> SearchAsync(DirectoryAccount admin, SettingsDirectorySearch search, CancellationToken cancellationToken)
    {
        LastSettingsSearch = search;
        AdminCalls.Add($"settings {search.Kind} {search.Text} by {admin.SamAccountName}");
        var all = search.Kind switch
        {
            SettingsDirectoryKind.Group => Groups,
            SettingsDirectoryKind.Attribute => Attributes,
            _ => Containers,
        };
        return Task.FromResult<IReadOnlyList<SettingsDirectoryEntry>>(
            [.. all.Where(entry => entry.Label.Contains(search.Text, StringComparison.OrdinalIgnoreCase)).Take(search.MaxResults + 1)]);
    }
}
