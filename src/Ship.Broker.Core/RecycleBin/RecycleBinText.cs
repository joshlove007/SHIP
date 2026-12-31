using Ship.Broker.Core.Admin;
using Ship.Broker.Core.DirectoryText;
using Ship.Channel;

namespace Ship.Broker.Core.RecycleBin;

/// <summary>Filters, names and the rules about what a deleted object is and what can be restored.</summary>
public static class RecycleBinText
{
    /// <summary>Days a deleted object stays restorable when neither msDS-deletedObjectLifetime nor tombstoneLifetime is set.</summary>
    public const int DefaultLifetimeDays = 60;

    /// <summary>The most deleted OUs SHIP restores in front of an object, outermost first.</summary>
    public const int MaxDeletedParents = 10;

    /// <summary>What's read of a deleted object. Never secrets: the console's read rules drop anything the policy hides.</summary>
    public static IReadOnlyList<string> Attributes { get; } =
    [
        "objectGUID", "objectClass", "objectSid", "msDS-LastKnownRDN", "lastKnownParent", "whenChanged", "isDeleted", "isRecycled",
        "sAMAccountName", "userPrincipalName", "displayName", "userAccountControl", "adminCount", "isCriticalSystemObject", "dNSHostName",
        "mail", "groupType", "primaryGroupID",
    ];

    /// <summary>What the rules rest on. If one of them couldn't be read, nothing is listed or restored.</summary>
    public static IReadOnlyList<string> Decisive { get; } =
    [
        "objectGUID", "objectClass", "objectSid", "msDS-LastKnownRDN", "lastKnownParent", "isDeleted", "isRecycled", "sAMAccountName",
        "userAccountControl", "adminCount", "isCriticalSystemObject",
    ];

    private static readonly string[] SearchedAttributes = ["msDS-LastKnownRDN", "sAMAccountName", "displayName"];

    /// <summary>The LDAP filter for a search of Deleted Objects: deleted objects of the kind asked for, matching the text (escaped).</summary>
    public static string Filter(AdminDeletedFilter kind, string? text, IReadOnlySet<string> hidden)
    {
        ArgumentNullException.ThrowIfNull(hidden);
        var kindFilter = kind switch
        {
            AdminDeletedFilter.User => "(&(objectClass=user)(!(objectClass=computer)))",
            AdminDeletedFilter.Group => "(objectClass=group)",
            AdminDeletedFilter.Computer => "(objectClass=computer)",
            AdminDeletedFilter.Contact => "(objectClass=contact)",
            AdminDeletedFilter.OrganizationalUnit => "(objectClass=organizationalUnit)",
            _ => "(|(objectClass=user)(objectClass=group)(objectClass=contact)(objectClass=organizationalUnit))",
        };
        var textFilter = string.Empty;
        if (!string.IsNullOrWhiteSpace(text))
        {
            var value = LdapFilter.Escape(text.Trim());
            var terms = SearchedAttributes.Where(name => !hidden.Contains(name)).Select(name => $"({name}=*{value}*)").ToList();
            textFilter = terms.Count == 0 ? "(!(objectClass=*))" : $"(|{string.Concat(terms)})";
        }

        return $"(&(isDeleted=TRUE){kindFilter}{textFilter})";
    }

    /// <summary>What SHIP restores: users, groups, computers, service accounts, contacts and OUs.</summary>
    public static bool IsRestorableKind(AdminObjectKind kind) => kind is AdminObjectKind.User or AdminObjectKind.Group or AdminObjectKind.Computer
        or AdminObjectKind.ServiceAccount or AdminObjectKind.Contact or AdminObjectKind.OrganizationalUnit;

    /// <summary>The Deleted Objects container of the domain.</summary>
    public static string DeletedObjectsDn(string domainDn) => "CN=Deleted Objects," + domainDn;

    /// <summary>Whether a DN names a deleted object: one in a Deleted Objects container, or with the mark Active Directory adds to a deleted object's name.</summary>
    public static bool IsDeletedDn(string distinguishedName)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        return AdminDirectoryText.SplitRdns(distinguishedName).Any(rdn =>
            rdn.Contains("\\0ADEL:", StringComparison.OrdinalIgnoreCase) || rdn.Equals("CN=Deleted Objects", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>The name in a DN's first RDN without the mark Active Directory adds when it deletes the object (a line break, DEL: and its objectGUID).</summary>
    public static string LiveName(string distinguishedName)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        var name = DistinguishedNames.FirstValue(distinguishedName);
        var mark = name.IndexOf('\n', StringComparison.Ordinal);
        return mark >= 0 ? name[..mark] : name;
    }

    /// <summary>The RDN attribute an object of this kind is restored with.</summary>
    public static string RdnType(AdminObjectKind kind) => kind == AdminObjectKind.OrganizationalUnit ? "OU" : "CN";

    /// <summary>What a DN's first RDN says about the kind of container it names, for its icon.</summary>
    public static AdminObjectKind ContainerKind(string distinguishedName)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        return distinguishedName.TrimStart() switch
        {
            var dn when dn.StartsWith("OU=", StringComparison.OrdinalIgnoreCase) => AdminObjectKind.OrganizationalUnit,
            var dn when dn.StartsWith("DC=", StringComparison.OrdinalIgnoreCase) => AdminObjectKind.Domain,
            var dn when dn.StartsWith("CN=", StringComparison.OrdinalIgnoreCase) => AdminObjectKind.Container,
            _ => AdminObjectKind.Other,
        };
    }

    /// <summary>
    /// The days a deleted object can be restored: msDS-deletedObjectLifetime, else tombstoneLifetime, else 60, as Active
    /// Directory uses them. Null when they couldn't be read.
    /// </summary>
    public static int? RestorableDays(RecycleBinState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        if (!state.LifetimesRead)
        {
            return null;
        }

        return (int)Math.Min(Positive(state.DeletedObjectLifetime) ?? Positive(state.TombstoneLifetime) ?? DefaultLifetimeDays, int.MaxValue);

        static long? Positive(long? days) => days is > 0 ? days : null;
    }

    /// <summary>The DNS name of a domain from its DN (DC=example,DC=com gives example.com), or null when it isn't a domain DN.</summary>
    public static string? DnsName(string? domainDn)
    {
        if (string.IsNullOrWhiteSpace(domainDn))
        {
            return null;
        }

        var parts = AdminDirectoryText.SplitRdns(domainDn);
        return parts.All(part => part.StartsWith("DC=", StringComparison.OrdinalIgnoreCase) && part.Length > 3)
            ? string.Join('.', parts.Select(DistinguishedNames.FirstValue))
            : null;
    }
}
