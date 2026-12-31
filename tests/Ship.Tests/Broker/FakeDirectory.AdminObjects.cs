using System.Globalization;
using System.Text;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.PasswordPolicies;
using Ship.Channel;

namespace Ship.Tests.Broker;

// Groups, computers, OUs and the attribute editor: a small domain tree with a schema, held as raw entries the way LDAP
// returns them (DN values in extended form, memberOf computed from the groups' member values).
internal sealed partial class FakeDirectory : IAdminObjectDirectory
{
    public const string DomainDn = "DC=example,DC=test";
    public const string DomainSid = "S-1-5-21-100-200-300";

    public static readonly Guid DomainId = ObjectId(900);
    public static readonly Guid StaffOuId = ObjectId(901);
    public static readonly Guid GroupsOuId = ObjectId(902);
    public static readonly Guid ComputersOuId = ObjectId(903);
    public static readonly Guid DomainControllersOuId = ObjectId(904);
    public static readonly Guid UsersContainerId = ObjectId(905);
    public static readonly Guid SystemContainerId = ObjectId(906);
    public static readonly Guid AdminSdHolderId = ObjectId(907);
    /// <summary>Groups whose members the connection refuses to change (the Linux broker's protected groups).</summary>
    public HashSet<Guid> LockedGroups { get; } = [];

    public Task<bool> RefusesMembershipAsync(DirectoryAccount admin, Guid group, CancellationToken cancellationToken) =>
        Task.FromResult(LockedGroups.Contains(group));

    public static readonly Guid StaffGroupId = ObjectId(910);
    public static readonly Guid ShipAdminsGroupId = ObjectId(911);
    public static readonly Guid DomainAdminsGroupId = ObjectId(912);
    public static readonly Guid DomainUsersGroupId = ObjectId(913);
    public static readonly Guid AllStaffListId = ObjectId(914);
    public static readonly Guid WorkstationId = ObjectId(920);
    public static readonly Guid DomainControllerId = ObjectId(921);
    public static readonly Guid VendorContactId = ObjectId(930);

    private readonly List<FakeObject> _objects = SeedObjects();

    private void AddPendingObject(AdminUserDetails user)
    {
        var item = UserObject(user.Summary.Id, user.DistinguishedName, user.Summary.DisplayName, user.Summary.SamAccountName,
            user.Summary.Sid[DomainSid.Length..], isProtected: false, enabled: false);
        item.Values["description"] = [user.Description!];
        _objects.Add(item);
    }

    /// <summary>Every attribute name requested in a read, to check what the broker never asks for.</summary>
    public List<string> RequestedAttributes { get; } = [];

    /// <summary>False acts like direct LDAP mode, where groups, computers, OUs and the attribute editor aren't offered.</summary>
    public bool ObjectsAvailable { get; set; } = true;

    bool IAdminObjectDirectory.IsAvailable => ObjectsAvailable;

    /// <summary>With <see cref="ObjectsAvailable"/> false, true acts like the Linux broker: the tree, groups, OUs and creating objects, nothing else.</summary>
    public bool ObjectsLimited { get; set; }

    bool IAdminObjectDirectory.IsLimited => ObjectsLimited;

    public List<AdminEntrySearch> ObjectSearches { get; } = [];

    public int SchemaReads { get; private set; }

    /// <summary>When set, the next modify returns this instead of being applied.</summary>
    public AdminChangeOutcome? NextModifyOutcome { get; set; }

    /// <summary>Runs once, just before the next modify, like a change someone else makes between SHIP's read and its write.</summary>
    public Action? BeforeNextModify { get; set; }

    /// <summary>The modifications of the last modify, as sent.</summary>
    public IReadOnlyList<AdminModification>? LastModifications { get; private set; }

    public sealed class FakeObject(Guid id, string distinguishedName)
    {
        public Guid Id { get; } = id;

        public string DistinguishedName { get; set; } = distinguishedName;

        public Dictionary<string, List<string>> Values { get; } = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>Protected from accidental deletion; null when the admin can't read its permissions.</summary>
    public bool? ProtectedFromDeletion { get; set; } = false;

        /// <summary>Attributes Active Directory doesn't let the admin write on this object (left out of allowedAttributesEffective).</summary>
        public HashSet<string> DenyWrite { get; } = new(StringComparer.OrdinalIgnoreCase);

        public string? Text(string name) => Values.TryGetValue(name, out var values) ? values.FirstOrDefault() : null;
    }

    public FakeObject Object(Guid id) => _objects.Single(item => item.Id == id);

    public FakeObject Object(string distinguishedName) => _objects.Single(item => string.Equals(item.DistinguishedName, distinguishedName, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Adds what AD names below the domain but keeps in other naming contexts: the Configuration partition with a KDS root key,
    /// and the DomainDnsZones partition. A real AD never returns them from a domain search; this fake does, to prove SHIP
    /// checks for itself.
    /// </summary>
    public (Guid Configuration, Guid RootKey, Guid DnsZones) AddOtherNamingContexts()
    {
        var configuration = ObjectId(940);
        var rootKey = ObjectId(941);
        var dnsZones = ObjectId(942);
        _objects.Add(Container(configuration, "CN=Configuration," + DomainDn, "configuration"));
        _objects.Add(Make(rootKey, "CN=Root Key,CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration," + DomainDn,
            ["top", "msKds-ProvRootKey"], ("name", "Root Key"), ("description", "Root key"), ("msKds-RootKeyData", "secret")));
        _objects.Add(Make(dnsZones, "DC=DomainDnsZones," + DomainDn, ["top", "domainDNS"], ("name", "DomainDnsZones")));
        return (configuration, rootKey, dnsZones);
    }

    /// <summary>Adds a security group with these members (by DN), for nested membership; its id.</summary>
    public Guid AddGroup(int number, string name, params string[] memberDns)
    {
        var id = ObjectId(number);
        _objects.Add(Group(id, $"CN={name},OU=Groups," + DomainDn, name, $"-{number}", unchecked((int)0x80000002)));
        foreach (var dn in memberDns)
        {
            Add(Object(id), "member", dn);
        }

        return id;
    }

    /// <summary>Adds the SHIP Apps OU with the readers group and one app account outside the group, as "Connect an app" makes them.</summary>
    public (Guid Ou, Guid Readers, Guid App) AddAppReaders()
    {
        var ou = ObjectId(960);
        var readers = ObjectId(961);
        var app = ObjectId(962);
        _objects.Add(Container(ou, "OU=SHIP Apps," + DomainDn, "organizationalUnit"));
        _objects.Add(Group(readers, "CN=SHIP App Readers,OU=SHIP Apps," + DomainDn, "ship-app-readers", "-3930", unchecked((int)0x80000002)));
        _objects.Add(UserObject(app, "CN=App: Gitea,OU=SHIP Apps," + DomainDn, "App: Gitea", "app-gitea", "-3932"));
        return (ou, readers, app);
    }

    /// <summary>Adds <paramref name="count"/> users to a group "Big Group" (created on first use), to try ranged membership and paging.</summary>
    public Guid AddBigGroup(int count)
    {
        var id = ObjectId(915);
        if (_objects.All(item => item.Id != id))
        {
            _objects.Add(Group(id, "CN=Big Group,OU=Groups," + DomainDn, "Big Group", "-3115", unchecked((int)0x80000002)));
        }

        var group = Object(id);
        for (var i = 1; i <= count; i++)
        {
            var dn = $"CN=Member {i:D4},OU=Staff,{DomainDn}";
            _objects.Add(UserObject(ObjectId(10_000 + i), dn, $"Member {i:D4}", $"member{i:D4}", $"-{20_000 + i}"));
            Add(group, "member", dn);
        }

        return id;
    }

    /// <summary>The most values admin reads return for an attribute, below what was asked (as when Active Directory stops early).</summary>
    public Dictionary<string, int> ValueLimits { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Attributes the admin's permissions don't let them read: admin reads leave them out, as Active Directory does.</summary>
    public HashSet<string> AttributesUnreadable { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Objects whose admin reads throw, as when the connection to the DC drops.</summary>
    public HashSet<Guid> AdminReadThrows { get; } = [];

    public Task<AdminEntry?> ReadAsync(DirectoryAccount admin, AdminTarget? target, IReadOnlyCollection<string> attributes, int maxValues, CancellationToken cancellationToken)
    {
        if (target?.ObjectGuid is { } wanted && AdminReadThrows.Contains(wanted))
        {
            throw new InvalidOperationException("The connection to the DC dropped.");
        }

        // Reads run as the admin (S4U), which needs their current name.
        ActAs(admin);
        RequestedAttributes.AddRange(attributes);
        var found = target is null ? Object(DomainId)
            : _objects.FirstOrDefault(item => !HiddenFromAdmins.Contains(item.Id) && (item.Id == target.ObjectGuid ||
                (target.Sid is not null && string.Equals(item.Text("objectSid"), target.Sid, StringComparison.OrdinalIgnoreCase))));
        return Task.FromResult(found is null ? null : ToEntry(found, attributes, maxValues));
    }

    public Task<AdminEntryPage> SearchAsync(DirectoryAccount admin, AdminEntrySearch search, CancellationToken cancellationToken)
    {
        ObjectSearches.Add(search);
        AdminCalls.Add($"search objects {search.Text} by {admin.SamAccountName}");
        var baseDn = search.Base is { } id ? _objects.FirstOrDefault(item => item.Id == id)?.DistinguishedName : DomainDn;
        if (baseDn is null)
        {
            return Task.FromResult(new AdminEntryPage([], false));
        }

        var matches = _objects.Where(item => !HiddenFromAdmins.Contains(item.Id) &&
                (search.Subtree ? item.DistinguishedName.EndsWith(baseDn, StringComparison.OrdinalIgnoreCase) : string.Equals(Parent(item.DistinguishedName), baseDn, StringComparison.OrdinalIgnoreCase)) &&
                (search.Ids is null ? Matches(item, search) : search.Ids.Contains(item.Id)) &&
                (search.MemberOfDn is not { } group || Object(group).Values.GetValueOrDefault("member")?.Contains(item.DistinguishedName, StringComparer.OrdinalIgnoreCase) == true))
            .ToList();
        return Task.FromResult(new AdminEntryPage([.. matches.Take(search.MaxEntries).Select(item => ToEntry(item, search.Attributes, int.MaxValue))], matches.Count > search.MaxEntries));
    }

    public Task<DirectorySchema> ReadSchemaAsync(DirectoryAccount admin, CancellationToken cancellationToken)
    {
        SchemaReads++;
        return Task.FromResult(Schema);
    }

    /// <summary>Runs once before the next read of protection from accidental deletion (the start of a delete's checks).</summary>
    public Action? BeforeProtectionRead { get; set; }

    public Task<bool?> IsProtectedFromDeletionAsync(DirectoryAccount admin, Guid target, CancellationToken cancellationToken)
    {
        if (BeforeProtectionRead is { } meanwhile)
        {
            BeforeProtectionRead = null;
            meanwhile();
        }

        return Task.FromResult(_objects.FirstOrDefault(item => item.Id == target)?.ProtectedFromDeletion);
    }

    public Task<AdminChangeOutcome> ModifyAsync(DirectoryAccount admin, Guid target, IReadOnlyList<AdminModification> modifications, bool permissive, CancellationToken cancellationToken)
    {
        AdminCalls.Add($"modify {target} {string.Join(",", modifications.Select(modification => modification.Name))} by {admin.SamAccountName}");
        LastModifications = modifications;
        if (BeforeNextModify is { } meanwhile)
        {
            BeforeNextModify = null;
            meanwhile();
        }

        if (NextModifyOutcome is { } forced)
        {
            NextModifyOutcome = null;
            return Task.FromResult(forced);
        }

        if (_objects.FirstOrDefault(item => item.Id == target) is not { } found)
        {
            return Task.FromResult(AdminChangeOutcome.NotFound);
        }

        // Like AD: all modifications apply together or not at all.
        var copy = found.Values.ToDictionary(pair => pair.Key, pair => pair.Value.ToList(), StringComparer.OrdinalIgnoreCase);
        foreach (var modification in modifications)
        {
            if (found.DenyWrite.Contains(modification.Name))
            {
                return Task.FromResult(AdminChangeOutcome.AccessDenied);
            }

            var values = copy.TryGetValue(modification.Name, out var existing) ? existing : copy[modification.Name] = [];
            if (modification.Replace)
            {
                values.Clear();
                values.AddRange(modification.Add.Select(raw => Stored(modification.Name, raw)));
                continue;
            }

            foreach (var value in modification.Remove.Select(raw => Stored(modification.Name, raw)))
            {
                var index = values.FindIndex(current => string.Equals(current, value, StringComparison.OrdinalIgnoreCase));
                if (index < 0 && !permissive)
                {
                    return Task.FromResult(AdminChangeOutcome.Conflict);
                }

                if (index >= 0)
                {
                    values.RemoveAt(index);
                }
            }

            foreach (var value in modification.Add.Select(raw => Stored(modification.Name, raw)))
            {
                if (values.Contains(value, StringComparer.OrdinalIgnoreCase))
                {
                    if (!permissive)
                    {
                        return Task.FromResult(AdminChangeOutcome.Conflict);
                    }

                    continue;
                }

                values.Add(value);
            }

            if (Schema.Attribute(modification.Name) is { IsSingleValued: true } && values.Count > 1)
            {
                return Task.FromResult(AdminChangeOutcome.Conflict);
            }
        }

        found.Values.Clear();
        foreach (var (name, values) in copy.Where(pair => pair.Value.Count > 0))
        {
            found.Values[name] = values;
        }

        // Members of this group are denied changing their password (an entry for the group in their permissions).
        if (GroupDeniesChangePassword == target)
        {
            foreach (var memberDn in found.Values.GetValueOrDefault("member") ?? [])
            {
                if (_objects.FirstOrDefault(item => string.Equals(item.DistinguishedName, memberDn, StringComparison.OrdinalIgnoreCase)) is { } member)
                {
                    CannotChangePassword.Add(member.Id);
                }
            }
        }

        // This group's entry is the only allow of changing a password: whoever it loses can't any more, whoever it gains can.
        if (GroupAllowsChangePassword == target)
        {
            foreach (var modification in modifications.Where(modification => string.Equals(modification.Name, "member", StringComparison.OrdinalIgnoreCase)))
            {
                foreach (var (raw, allowed) in modification.Remove.Select(raw => (raw, false)).Concat(modification.Add.Select(raw => (raw, true))))
                {
                    if (_objects.FirstOrDefault(item => string.Equals(item.DistinguishedName, Encoding.UTF8.GetString(raw), StringComparison.OrdinalIgnoreCase)) is { } user)
                    {
                        if (allowed)
                        {
                            CannotChangePassword.Remove(user.Id);
                        }
                        else
                        {
                            CannotChangePassword.Add(user.Id);
                        }
                    }
                }
            }
        }

        // The signed-in admin's membership of the admin group runs through this one membership (a group they're in).
        if (AdminAccessThrough is { } edge && edge.Group == target && GroupMembers.TryGetValue(AdminGroup, out var admins))
        {
            var held = found.Values.GetValueOrDefault("member")?.Contains(edge.MemberDn, StringComparer.OrdinalIgnoreCase) == true;
            if (held)
            {
                admins.Add(Jordan.Sid);
            }
            else
            {
                admins.Remove(Jordan.Sid);
            }
        }

        return Task.FromResult(AdminChangeOutcome.Done);
    }

    /// <summary>A group whose members are denied changing their own password.</summary>
    public Guid? GroupDeniesChangePassword { get; set; }

    /// <summary>A group whose entry is the only allow of changing a password: a user it loses can't change theirs, one it gains can.</summary>
    public Guid? GroupAllowsChangePassword { get; set; }

    /// <summary>A group and a member of it through which Jordan is in the admin group: removing that membership takes him out.</summary>
    public (Guid Group, string MemberDn)? AdminAccessThrough { get; set; }

    /// <summary>A value as this fake keeps it: binary (octet string) values as hex, everything else as text.</summary>
    private static string Stored(string name, byte[] raw) => Schema.Attribute(name)?.Syntax == "2.5.5.10" ? Convert.ToHexString(raw) : Encoding.UTF8.GetString(raw);

    private static bool Matches(FakeObject item, AdminEntrySearch search)
    {
        var classes = item.Values.GetValueOrDefault("objectClass") ?? [];
        var kind = AdminObjectText.KindOf(classes);
        var kindMatches = search.ContainersOnly ? AdminObjectText.IsContainer(kind) && kind != AdminObjectKind.Domain : search.Kind switch
        {
            AdminObjectFilter.Container => AdminObjectText.IsContainer(kind) && kind != AdminObjectKind.Domain,
            AdminObjectFilter.User => kind == AdminObjectKind.User,
            AdminObjectFilter.Group => kind == AdminObjectKind.Group,
            AdminObjectFilter.Computer => kind == AdminObjectKind.Computer,
            AdminObjectFilter.Contact => kind == AdminObjectKind.Contact,
            AdminObjectFilter.Member => AdminObjectText.IsPrincipal(kind),
            _ => true,
        };
        var textMatches = search.Text.Length == 0 || SearchedAttributes
            .Any(name => item.Text(name)?.Contains(search.Text, StringComparison.OrdinalIgnoreCase) == true);
        return kindMatches && textMatches && (search.Advanced || item.Text("showInAdvancedViewOnly") != "TRUE");
    }

    private AdminEntry ToEntry(FakeObject item, IEnumerable<string> attributes, int maxValues)
    {
        var classes = item.Values.GetValueOrDefault("objectClass") ?? [];
        var (allowed, _) = Schema.AllowedFor(classes);
        var entry = new Dictionary<string, AdminEntryValues>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in attributes.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            List<string> values = name.ToUpperInvariant() switch
            {
                "ALLOWEDATTRIBUTES" => [.. allowed],
                "ALLOWEDATTRIBUTESEFFECTIVE" => [.. allowed.Where(attribute => Schema.Attribute(attribute) is { IsSystemOnly: false, IsConstructed: false, IsBackLink: false } && !item.DenyWrite.Contains(attribute))],
                "MEMBEROF" => [.. _objects.Where(group => group.Values.GetValueOrDefault("member")?.Contains(item.DistinguishedName, StringComparer.OrdinalIgnoreCase) == true).Select(group => group.DistinguishedName)],
                "DIRECTREPORTS" => [.. _objects.Where(report => report.Values.GetValueOrDefault("manager")?.Contains(item.DistinguishedName, StringComparer.OrdinalIgnoreCase) == true).Select(report => report.DistinguishedName)],
                "CANONICALNAME" => [AdminDirectoryText.ContainerPath(item.DistinguishedName) + "/" + item.Text("name")],
                "MSDS-PARENTDISTNAME" => Parent(item.DistinguishedName) is { } parent ? [parent] : [],
                _ => item.Values.GetValueOrDefault(name) ?? [],
            };
            if (values.Count == 0 || AttributesUnreadable.Contains(name))
            {
                continue;
            }

            var syntax = Schema.Attribute(name)?.Syntax;
            var raw = values.Select(value => syntax switch
            {
                "2.5.5.1" => Encoding.UTF8.GetBytes(Extended(value)),
                "2.5.5.17" => SidBytes(value),
                _ when name.Equals("objectGUID", StringComparison.OrdinalIgnoreCase) => Guid.Parse(value).ToByteArray(),
                "2.5.5.10" => Convert.FromHexString(value),
                _ => Encoding.UTF8.GetBytes(value),
            }).ToList();
            var limit = ValueLimits.TryGetValue(name, out var cut) ? Math.Min(cut, maxValues) : maxValues;
            entry[name] = new AdminEntryValues([.. raw.Take(limit)], raw.Count > limit);
        }

        return new AdminEntry(Extended(item.DistinguishedName), entry);
    }

    private string Extended(string dn) =>
        _objects.FirstOrDefault(item => string.Equals(item.DistinguishedName, dn, StringComparison.OrdinalIgnoreCase)) is { } target ? $"<GUID={target.Id:D}>;{dn}" : dn;

    private static string? Parent(string dn) => AdminDirectoryText.SplitRdns(dn) is { Count: > 1 } parts ? string.Join(",", parts.Skip(1)) : null;

    private static void Add(FakeObject item, string name, string value)
    {
        if (!item.Values.TryGetValue(name, out var values))
        {
            item.Values[name] = values = [];
        }

        values.Add(value);
    }

    private static Guid ObjectId(int number) => new($"00000000-0000-0000-0000-{number:D12}");

    internal static byte[] SidBytes(string sid)
    {
        var parts = sid.Split('-');
        var subAuthorities = parts.Skip(3).Select(part => uint.Parse(part, CultureInfo.InvariantCulture)).ToList();
        var bytes = new byte[8 + (4 * subAuthorities.Count)];
        bytes[0] = 1;
        bytes[1] = (byte)subAuthorities.Count;
        bytes[7] = byte.Parse(parts[2], CultureInfo.InvariantCulture);
        for (var i = 0; i < subAuthorities.Count; i++)
        {
            BitConverter.GetBytes(subAuthorities[i]).CopyTo(bytes, 8 + (4 * i));
        }

        return bytes;
    }

    private static FakeObject Make(Guid id, string dn, string[] classes, params (string Name, string Value)[] values)
    {
        var item = new FakeObject(id, dn);
        item.Values["objectClass"] = [.. classes];
        item.Values["objectGUID"] = [id.ToString("D")];
        item.Values["name"] = [Ship.Broker.Core.DirectoryText.DistinguishedNames.FirstValue(dn)];
        item.Values["whenCreated"] = ["20250101120000.0Z"];
        item.Values["whenChanged"] = ["20261201120000.0Z"];
        foreach (var (name, value) in values)
        {
            Add(item, name, value);
        }

        return item;
    }

    private static FakeObject Container(Guid id, string dn, string objectClass, bool critical = false, bool advanced = false) =>
        Make(id, dn, ["top", objectClass], [.. Critical(critical), .. advanced ? new[] { ("showInAdvancedViewOnly", "TRUE") } : []]);

    private static (string, string)[] Critical(bool critical) => critical ? [("isCriticalSystemObject", "TRUE")] : [];

    private static FakeObject Group(Guid id, string dn, string sam, string rid, int groupType, bool isProtected = false, bool critical = false) =>
        Make(id, dn, ["top", "group"],
        [
            ("sAMAccountName", sam), ("objectSid", DomainSid + rid), ("groupType", groupType.ToString(CultureInfo.InvariantCulture)),
            .. isProtected ? new[] { ("adminCount", "1") } : [], .. Critical(critical),
        ]);

    private static FakeObject UserObject(Guid id, string dn, string displayName, string sam, string rid, bool isProtected = false, bool enabled = true) =>
        Make(id, dn, ["top", "person", "organizationalPerson", "user"],
        [
            ("displayName", displayName), ("sAMAccountName", sam), ("userPrincipalName", $"{sam}@example.test"), ("objectSid", DomainSid + rid),
            ("userAccountControl", (enabled ? 0x200 : 0x202).ToString(CultureInfo.InvariantCulture)), ("primaryGroupID", "513"),
            ("pwdLastSet", "134094816000000000"), ("description", "Test account"), .. isProtected ? new[] { ("adminCount", "1") } : [],
        ]);

    private static List<FakeObject> SeedObjects()
    {
        var staff = "OU=Staff," + DomainDn;
        var groups = "OU=Groups," + DomainDn;
        var users = "CN=Users," + DomainDn;
        var objects = new List<FakeObject>
        {
            Make(DomainId, DomainDn, ["top", "domain", "domainDNS"], ("objectSid", DomainSid), ("isCriticalSystemObject", "TRUE"), ("maxPwdAge", "-36288000000000"),
                ("minPwdLength", "7"), ("pwdProperties", "1"), ("pwdHistoryLength", "24"), ("minPwdAge", "-864000000000"), ("lockoutThreshold", "0"),
                ("lockoutDuration", "-18000000000"), ("lockOutObservationWindow", "-18000000000")),
            Container(StaffOuId, staff, "organizationalUnit"),
            Container(GroupsOuId, groups, "organizationalUnit"),
            Container(ComputersOuId, "OU=Computers," + DomainDn, "organizationalUnit"),
            Container(DomainControllersOuId, "OU=Domain Controllers," + DomainDn, "organizationalUnit", critical: true),
            Container(UsersContainerId, users, "container", critical: true),
            Container(SystemContainerId, "CN=System," + DomainDn, "container", critical: true, advanced: true),
            Container(AdminSdHolderId, "CN=AdminSDHolder,CN=System," + DomainDn, "container", advanced: true),
            Group(StaffGroupId, "CN=Staff," + groups, "Staff", "-3110", unchecked((int)0x80000002)),
            Group(ShipAdminsGroupId, $"CN={AdminGroup}," + groups, AdminGroup, "-3111", unchecked((int)0x80000002)),
            Group(DomainAdminsGroupId, "CN=Domain Admins," + users, "Domain Admins", "-512", unchecked((int)0x80000002), isProtected: true, critical: true),
            Group(DomainUsersGroupId, "CN=Domain Users," + users, "Domain Users", "-513", unchecked((int)0x80000002), critical: true),
            Group(AllStaffListId, "CN=All Staff," + groups, "All Staff", "-3114", 0x8),
            Make(WorkstationId, "CN=WS-ANN,OU=Computers," + DomainDn, ["top", "person", "organizationalPerson", "user", "computer"],
                ("sAMAccountName", "WS-ANN$"), ("objectSid", DomainSid + "-4120"), ("userAccountControl", "4096"), ("dNSHostName", "ws-ann.example.test"),
                ("operatingSystem", "Windows 11 Pro"), ("operatingSystemVersion", "10.0 (26100)"), ("primaryGroupID", "515"), ("location", "Office 2")),
            Make(DomainControllerId, "CN=DC01,OU=Domain Controllers," + DomainDn, ["top", "person", "organizationalPerson", "user", "computer"],
                ("sAMAccountName", "DC01$"), ("objectSid", DomainSid + "-1000"), ("userAccountControl", "532480"), ("dNSHostName", "dc01.example.test"),
                ("operatingSystem", "Windows Server 2025 Datacenter"), ("isCriticalSystemObject", "TRUE"), ("primaryGroupID", "516")),
            Make(VendorContactId, "CN=Vendor Contact," + staff, ["top", "person", "organizationalPerson", "contact"], ("displayName", "Vendor Contact"), ("mail", "vendor@partner.example")),
        };

        foreach (var user in new[] { Ann, LockedBob, ProtectedDana, Krbtgt, JordanAsTarget })
        {
            var summary = user.Summary;
            objects.Add(UserObject(summary.Id, user.DistinguishedName, summary.DisplayName, summary.SamAccountName, summary.Sid[DomainSid.Length..], summary.IsProtected, summary.Enabled));
        }

        objects.Single(item => item.Id == StaffOuId).ProtectedFromDeletion = true;
        objects.Single(item => item.Id == GroupsOuId).ProtectedFromDeletion = false;
        Add(objects.Single(item => item.Id == StaffGroupId), "member", Ann.DistinguishedName);
        Add(objects.Single(item => item.Id == StaffGroupId), "member", LockedBob.DistinguishedName);
        Add(objects.Single(item => item.Id == StaffGroupId), "member", JordanAsTarget.DistinguishedName);
        Add(objects.Single(item => item.Id == StaffGroupId), "managedBy", JordanAsTarget.DistinguishedName);
        Add(objects.Single(item => item.Id == ShipAdminsGroupId), "member", JordanAsTarget.DistinguishedName);
        Add(objects.Single(item => item.Id == DomainAdminsGroupId), "member", ProtectedDana.DistinguishedName);
        Add(objects.Single(item => item.Id == AllStaffListId), "member", StaffGroupDn);
        Add(objects.Single(item => item.Id == AllStaffListId), "mail", "all-staff@example.test");
        // The Account and Organization tabs: Bob reports to Ann, works in an office with a phone, and Dana has an admins' password policy.
        var bob = objects.Single(item => item.Id == LockedBob.Summary.Id);
        Add(bob, "manager", Ann.DistinguishedName);
        Add(bob, "title", "Support Engineer");
        Add(bob, "telephoneNumber", "+1 555 0102");
        Add(bob, "physicalDeliveryOfficeName", "Building 2");
        Add(bob, "accountExpires", "9223372036854775807");
        objects.Add(Container(PasswordSettingsContainerId, PasswordSettingsContainerDn, PasswordSettingsText.ContainerClass, advanced: true));
        objects.Add(Make(AdminsPasswordPolicyId, AdminsPasswordPolicyDn, ["top", "msDS-PasswordSettings"],
            ("msDS-PasswordSettingsPrecedence", "10"), ("msDS-MinimumPasswordLength", "16"), ("msDS-PasswordComplexityEnabled", "TRUE"),
            ("msDS-PasswordReversibleEncryptionEnabled", "FALSE"), ("msDS-PasswordHistoryLength", "24"),
            ("msDS-MinimumPasswordAge", "-864000000000"), ("msDS-MaximumPasswordAge", "-25920000000000"), ("msDS-LockoutThreshold", "5"),
            ("msDS-LockoutDuration", "-9223372036854775808"), ("msDS-LockoutObservationWindow", "-18000000000"),
            ("msDS-PSOAppliesTo", "CN=Domain Admins," + users), ("showInAdvancedViewOnly", "TRUE")));
        Add(objects.Single(item => item.Id == ProtectedDana.Summary.Id), "msDS-ResultantPSO", AdminsPasswordPolicyDn);
        return objects;
    }

    public static readonly Guid AdminsPasswordPolicyId = ObjectId(950);

    private const string AdminsPasswordPolicyDn = "CN=Admins,CN=Password Settings Container,CN=System," + DomainDn;

    private static readonly string[] SearchedAttributes = ["name", "displayName", "sAMAccountName", "dNSHostName", "mail"];

    private const string StaffGroupDn = "CN=Staff,OU=Groups," + DomainDn;

    /// <summary>A small schema with the classes and attributes the tests and the dev harness use.</summary>
    public static DirectorySchema Schema { get; } = new(
        [
            new ClassDefinition("top", null, [],
                ["description", "name", "objectGUID", "distinguishedName", "whenCreated", "whenChanged", "canonicalName", "isCriticalSystemObject",
                 "showInAdvancedViewOnly", "memberOf", "managedBy", "adminCount", "adminDescription", "allowedAttributes", "allowedAttributesEffective", "seeAlso"],
                ["objectClass", "objectCategory", "instanceType", "nTSecurityDescriptor"]),
            new ClassDefinition("person", "top", [], ["sn", "telephoneNumber", "userPassword"], ["cn"]),
            new ClassDefinition("organizationalPerson", "person", [],
                ["givenName", "initials", "title", "department", "company", "physicalDeliveryOfficeName", "mobile", "manager", "mail", "displayName",
                 "directReports", "otherTelephone", "homePhone", "otherHomePhone", "pager", "otherPager", "otherMobile", "facsimileTelephoneNumber",
                 "otherFacsimileTelephoneNumber", "ipPhone", "otherIpPhone", "streetAddress", "postOfficeBox", "l", "st", "postalCode", "c", "co", "countryCode"], []),
            new ClassDefinition("user", "organizationalPerson", ["securityPrincipal", "mailRecipient"],
                ["userAccountControl", "pwdLastSet", "lastLogonTimestamp", "accountExpires", "userPrincipalName", "servicePrincipalName",
                 "msDS-SupportedEncryptionTypes", "unicodePwd", "lockoutTime", "primaryGroupID", "msDS-User-Account-Control-Computed",
                 "msDS-AllowedToDelegateTo", "info", "pwmResponseSet", "employeeNumber", "scriptPath", "logonCount", "otherMailbox",
                 "logonHours", "userWorkstations", "msDS-ResultantPSO", "profilePath", "homeDirectory", "msTSExpireDate", "testUtcStamp"], []),
            new ClassDefinition("securityPrincipal", "top", [], ["sIDHistory", "tokenGroups", "sAMAccountType"], ["objectSid", "sAMAccountName"]),
            new ClassDefinition("mailRecipient", "top", [], ["thumbnailPhoto"], []),
            new ClassDefinition("computer", "user", [], ["dNSHostName", "operatingSystem", "operatingSystemVersion", "location", "msLAPS-Password", "ms-Mcs-AdmPwd"], []),
            new ClassDefinition("group", "top", ["securityPrincipal", "mailRecipient"], ["member", "info", "mail", "displayName"], ["groupType"]),
            new ClassDefinition("organizationalUnit", "top", [], ["gPLink"], ["ou"]),
            new ClassDefinition("container", "top", [], [], ["cn"]),
            new ClassDefinition("builtinDomain", "top", [], [], ["cn"]),
            new ClassDefinition("domain", "top", [], [], ["dc"]),
            new ClassDefinition("domainDNS", "domain", [], ["maxPwdAge", "minPwdLength", "minPwdAge", "pwdProperties", "pwdHistoryLength", "lockoutThreshold", "lockoutDuration", "lockOutObservationWindow"], []),
            new ClassDefinition("contact", "organizationalPerson", ["mailRecipient"], [], []),
            new ClassDefinition("msFVE-RecoveryInformation", "top", [], ["msFVE-VolumeGuid"], ["msFVE-RecoveryPassword", "msFVE-RecoveryGuid"]),
            new ClassDefinition("msDS-PasswordSettingsContainer", "top", [], [], ["cn"]),
            new ClassDefinition("msDS-PasswordSettings", "top", [], ["msDS-PSOAppliesTo"],
                ["msDS-PasswordSettingsPrecedence", "msDS-PasswordReversibleEncryptionEnabled", "msDS-MinimumPasswordLength", "msDS-PasswordComplexityEnabled",
                 "msDS-PasswordHistoryLength", "msDS-MinimumPasswordAge", "msDS-MaximumPasswordAge", "msDS-LockoutThreshold", "msDS-LockoutDuration",
                 "msDS-LockoutObservationWindow"]),
        ],
        [
            new AttributeDefinition("msDS-PasswordSettingsPrecedence", "2.5.5.9", 2, true),
            new AttributeDefinition("msDS-PasswordReversibleEncryptionEnabled", "2.5.5.8", 1, true),
            new AttributeDefinition("msDS-LockoutThreshold", "2.5.5.9", 2, true),
            new AttributeDefinition("msDS-LockoutDuration", "2.5.5.16", 65, true),
            new AttributeDefinition("msDS-LockoutObservationWindow", "2.5.5.16", 65, true),
            new AttributeDefinition("msDS-PSOAppliesTo", "2.5.5.1", 127, false, LinkId: 2118),
            new AttributeDefinition("minPwdAge", "2.5.5.16", 65, true),
            new AttributeDefinition("pwdProperties", "2.5.5.9", 2, true),
            new AttributeDefinition("pwdHistoryLength", "2.5.5.9", 2, true),
            new AttributeDefinition("lockoutThreshold", "2.5.5.9", 2, true),
            new AttributeDefinition("lockoutDuration", "2.5.5.16", 65, true),
            new AttributeDefinition("lockOutObservationWindow", "2.5.5.16", 65, true),
            Text("otherTelephone", 64, single: false), Text("homePhone", 64), Text("otherHomePhone", 64, single: false), Text("pager", 64),
            Text("otherPager", 64, single: false), Text("otherMobile", 64, single: false), Text("facsimileTelephoneNumber", 64),
            Text("otherFacsimileTelephoneNumber", 64, single: false), Text("ipPhone", 64), Text("otherIpPhone", 64, single: false),
            Text("streetAddress", 1024), Text("postOfficeBox", 40, single: false), Text("l", 128), Text("st", 128), Text("postalCode", 40),
            Text("c", 3), Text("co", 128), Text("userWorkstations", 1024),
            new AttributeDefinition("countryCode", "2.5.5.9", 2, true),
            new AttributeDefinition("logonHours", "2.5.5.10", 4, true),
            new AttributeDefinition("directReports", "2.5.5.1", 127, false, IsSystemOnly: true, LinkId: 43),
            new AttributeDefinition("msDS-ResultantPSO", "2.5.5.1", 127, true, SystemFlags: 0x4),
            new AttributeDefinition("msDS-MinimumPasswordLength", "2.5.5.9", 2, true),
            new AttributeDefinition("msDS-PasswordComplexityEnabled", "2.5.5.8", 1, true),
            new AttributeDefinition("msDS-PasswordHistoryLength", "2.5.5.9", 2, true),
            new AttributeDefinition("msDS-MinimumPasswordAge", "2.5.5.16", 65, true),
            new AttributeDefinition("msDS-MaximumPasswordAge", "2.5.5.16", 65, true),
            Text("cn", 64), Text("name", 255, systemOnly: true), Text("description", 1024, single: false), Text("displayName", 256), Text("sn", 64),
            Text("givenName", 64), Text("initials", 6), Text("title", 128), Text("department", 64), Text("company", 64), Text("physicalDeliveryOfficeName", 128),
            Text("telephoneNumber", 64), Text("mobile", 64), Text("mail", 256), Text("info", 1024), Text("employeeNumber", 16), Text("ou", 64), Text("dc", 255),
            Text("sAMAccountName", 256), Text("userPrincipalName", 1024), Text("servicePrincipalName", 2048, single: false),
            Text("msDS-AllowedToDelegateTo", 2048, single: false), Text("dNSHostName", 2048), Text("operatingSystem", 256), Text("operatingSystemVersion", 256),
            Text("location", 1024), Text("msLAPS-Password", 1024), Text("pwmResponseSet", 65536), Text("gPLink", 1024), Text("adminDescription", 1024),
            Text("scriptPath", 260), Text("otherMailbox", 256, single: false), Text("canonicalName", 1024, constructed: true),
            Text("l", 128), Text("profilePath", 260), Text("homeDirectory", 260),
            new AttributeDefinition("ms-Mcs-AdmPwd", "2.5.5.5", 19, true),
            new AttributeDefinition("objectClass", "2.5.5.2", 6, false),
            new AttributeDefinition("allowedAttributes", "2.5.5.2", 6, false, SystemFlags: 0x4),
            new AttributeDefinition("allowedAttributesEffective", "2.5.5.2", 6, false, SystemFlags: 0x4),
            new AttributeDefinition("objectCategory", "2.5.5.1", 127, true),
            new AttributeDefinition("distinguishedName", "2.5.5.1", 127, true, IsSystemOnly: true),
            new AttributeDefinition("member", "2.5.5.1", 127, false, LinkId: 2),
            new AttributeDefinition("memberOf", "2.5.5.1", 127, false, IsSystemOnly: true, LinkId: 3),
            new AttributeDefinition("managedBy", "2.5.5.1", 127, true, LinkId: 72),
            new AttributeDefinition("secretary", "2.5.5.1", 127, false),
            new AttributeDefinition("manager", "2.5.5.1", 127, true, LinkId: 42),
            new AttributeDefinition("msDS-parentdistname", "2.5.5.1", 127, true, IsSystemOnly: true, SystemFlags: 0x4),
            new AttributeDefinition("seeAlso", "2.5.5.1", 127, false),
            new AttributeDefinition("instanceType", "2.5.5.9", 2, true, IsSystemOnly: true),
            new AttributeDefinition("nTSecurityDescriptor", "2.5.5.15", 66, true),
            new AttributeDefinition("objectGUID", "2.5.5.10", 4, true, IsSystemOnly: true),
            new AttributeDefinition("objectSid", "2.5.5.17", 4, true, IsSystemOnly: true),
            new AttributeDefinition("sIDHistory", "2.5.5.17", 4, false),
            new AttributeDefinition("tokenGroups", "2.5.5.17", 4, false, SystemFlags: 0x4),
            new AttributeDefinition("whenCreated", "2.5.5.11", 24, true, IsSystemOnly: true),
            new AttributeDefinition("whenChanged", "2.5.5.11", 24, true, IsSystemOnly: true),
            new AttributeDefinition("msTSExpireDate", "2.5.5.11", 24, true),
            new AttributeDefinition("testUtcStamp", "2.5.5.11", 23, true),
            new AttributeDefinition("isCriticalSystemObject", "2.5.5.8", 1, true),
            new AttributeDefinition("showInAdvancedViewOnly", "2.5.5.8", 1, true),
            new AttributeDefinition("userAccountControl", "2.5.5.9", 2, true),
            new AttributeDefinition("msDS-User-Account-Control-Computed", "2.5.5.9", 2, true, SystemFlags: 0x4),
            new AttributeDefinition("groupType", "2.5.5.9", 2, true),
            new AttributeDefinition("sAMAccountType", "2.5.5.9", 2, true),
            new AttributeDefinition("primaryGroupID", "2.5.5.9", 2, true),
            new AttributeDefinition("adminCount", "2.5.5.9", 2, true),
            new AttributeDefinition("logonCount", "2.5.5.9", 2, true),
            new AttributeDefinition("minPwdLength", "2.5.5.9", 2, true, RangeLower: 0, RangeUpper: 256),
            new AttributeDefinition("msDS-SupportedEncryptionTypes", "2.5.5.9", 2, true),
            new AttributeDefinition("pwdLastSet", "2.5.5.16", 65, true),
            new AttributeDefinition("lastLogonTimestamp", "2.5.5.16", 65, true),
            new AttributeDefinition("accountExpires", "2.5.5.16", 65, true),
            new AttributeDefinition("lockoutTime", "2.5.5.16", 65, true),
            new AttributeDefinition("maxPwdAge", "2.5.5.16", 65, true),
            new AttributeDefinition("unicodePwd", "2.5.5.10", 4, true),
            new AttributeDefinition("userPassword", "2.5.5.10", 4, false),
            new AttributeDefinition("thumbnailPhoto", "2.5.5.10", 4, true),
            new AttributeDefinition("msLAPS-EncryptedPassword", "2.5.5.10", 4, true),
            new AttributeDefinition("msLAPS-PasswordExpirationTime", "2.5.5.16", 65, true),
            new AttributeDefinition("ms-Mcs-AdmPwdExpirationTime", "2.5.5.16", 65, true),
            new AttributeDefinition("msFVE-RecoveryGuid", "2.5.5.10", 4, true),
            new AttributeDefinition("msFVE-VolumeGuid", "2.5.5.10", 4, true),
            new AttributeDefinition("msFVE-RecoveryPassword", "2.5.5.12", 64, true),
        ]);

    private static AttributeDefinition Text(string name, long rangeUpper, bool single = true, bool systemOnly = false, bool constructed = false) =>
        new(name, "2.5.5.12", 64, single, systemOnly, constructed ? 0x4 : 0, RangeLower: 1, RangeUpper: rangeUpper);
}
