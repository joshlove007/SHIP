using System.Text.RegularExpressions;
using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.AdminDelegation;

/// <summary>
/// Turns the wizard's choices into exact permission entries, and says which entries are risky. Everything a choice names
/// (attributes, classes, extended rights) is resolved against the forest's schema and extended rights; a name that doesn't
/// resolve refuses the choice rather than granting something else.
/// </summary>
public static partial class DelegationRules
{
    /// <summary>The extended rights that let someone replicate every secret in the domain (DCSync).</summary>
    public static IReadOnlySet<Guid> ReplicationRights { get; } = new HashSet<Guid>
    {
        new("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"),
        new("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"),
        new("89e95b76-444d-4c62-991a-0facbeda640c"),
    };

    /// <summary>The general rights custom permissions offer, by key, with a warning for the risky ones.</summary>
    public static IReadOnlyList<(string Key, string Label, int Mask, string? Warning)> GeneralRights { get; } =
    [
        ("full-control", "Full control", AccessRights.FullControl, "Full control lets them change the permissions and take over the objects."),
        ("read", "Read", AccessRights.Read, null),
        ("write", "Write", AccessRights.Write, "Writing every property of user and computer accounts lets them take the accounts over."),
        ("list-contents", "List contents", AccessRights.ListChildren, null),
        ("read-all-properties", "Read all properties", AccessRights.ReadProperty, null),
        ("write-all-properties", "Write all properties", AccessRights.WriteProperty, "Writing every property of user and computer accounts lets them take the accounts over."),
        ("delete", "Delete", AccessRights.Delete, null),
        ("delete-subtree", "Delete subtree", AccessRights.DeleteTree, null),
        ("read-permissions", "Read permissions", AccessRights.ReadControl, null),
        ("modify-permissions", "Modify permissions", AccessRights.WriteDac, "Changing permissions lets them give themselves anything."),
        ("modify-owner", "Modify owner", AccessRights.WriteOwner, "Taking ownership lets them change the permissions and give themselves anything."),
        ("all-validated-writes", "All validated writes", AccessRights.Self, null),
        ("all-extended-rights", "All extended rights", AccessRights.ControlAccess, "All extended rights include resetting passwords and reading confidential attributes such as LAPS passwords."),
        ("create-children", "Create all child objects", AccessRights.CreateChild, null),
        ("delete-children", "Delete all child objects", AccessRights.DeleteChild, null),
    ];

    /// <summary>The classes custom permissions can be limited to.</summary>
    public static IReadOnlyList<string> CustomClasses { get; } =
        ["user", "group", "computer", "organizationalUnit", "contact", "inetOrgPerson", "msDS-GroupManagedServiceAccount"];

    /// <summary>
    /// Attributes whose write lets someone take over an account or run code elsewhere (on top of what
    /// <see cref="AdminAttributeRules.NeedRecentSignIn"/> lists): writing them is flagged like full control.
    /// </summary>
    // The mobile number needs a recent sign-in, but writing it takes over nothing: no code is ever sent to it.
    private static readonly HashSet<string> TakeoverAttributes = new(
        AdminAttributeRules.NeedRecentSignIn.Where(name => !string.Equals(name, ProfileAttributes.Mobile, StringComparison.OrdinalIgnoreCase)),
        StringComparer.OrdinalIgnoreCase)
    {
        "gPLink", "gPOptions", "msDS-AllowedToActOnBehalfOfOtherIdentity", "msDS-KeyCredentialLink",
    };

    /// <summary>Attributes that decide who may read a secret: writing one hands out the secret, so custom permissions never do.</summary>
    private static readonly HashSet<string> SecretGuards = new(StringComparer.OrdinalIgnoreCase) { "msDS-GroupMSAMembership" };

    /// <summary>
    /// What an entry lets someone write that can let them take over accounts or computers (an attribute such as
    /// servicePrincipalName, or a property set holding one, such as Account Restrictions with resource-based delegation), or
    /// null.
    /// </summary>
    public static string? TakeoverWrite(AccessEntry entry, AccessNameCatalog names)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(names);
        if ((AccessRights.Map(entry.Mask) & AccessRights.WriteProperty) == 0 || entry.ObjectType is not { } type)
        {
            return null;
        }

        return (names.Attribute(type) is { } attribute && TakeoverAttributes.Contains(attribute.Name)) || names.InSet(type).Any(member => TakeoverAttributes.Contains(member.Name))
            ? names.PropertyName(type)
            : null;
    }

    /// <summary>One entry the plan adds, who it's for and which choice it comes from.</summary>
    public sealed record PlannedEntry(AccessEntry Entry, AdminTrustee Trustee, string Source);

    /// <summary>A choice that can't be planned: (code, message for the admin, reason for the log).</summary>
    public sealed record Refusal(string Code, string Message, string Reason);

    /// <summary>The flags for an entry on an OU: inherited by everything below it, and only by descendants of a class when one is given.</summary>
    public static byte FlagsFor(bool thisObject, Guid? inheritedObjectType) =>
        (byte)(AccessEntry.ContainerInherit | (thisObject && inheritedObjectType is null ? 0 : AccessEntry.InheritOnly));

    /// <summary>
    /// The entries a task adds for one trustee, or why it can't be used in this forest. Optional entries the schema doesn't
    /// have are left out; a task needs at least one entry.
    /// </summary>
    public static (IReadOnlyList<AccessEntry>? Entries, string? Unavailable) TaskEntries(DelegationTasks.DelegationTask task, string sid, AccessNameCatalog names)
    {
        ArgumentNullException.ThrowIfNull(task);
        ArgumentNullException.ThrowIfNull(names);
        var entries = new List<AccessEntry>();
        foreach (var item in task.Entries)
        {
            Guid? objectType = null;
            if (item.ObjectType is { } named)
            {
                if (Resolve(named, item.Mask, names) is not { } id)
                {
                    if (item.Optional)
                    {
                        continue;
                    }

                    return (null, $"{Kind(named)} {Name(named)} isn't in this forest's schema.");
                }

                objectType = id;
            }

            Guid? inherited = null;
            if (item.AppliesTo is { } className)
            {
                if (names.Class(className) is not { } schemaClass)
                {
                    return (null, $"The class {className} isn't in this forest's schema.");
                }

                inherited = schemaClass.Id;
            }

            entries.Add(AccessEntry.Allow(sid, item.Mask, FlagsFor(item.AppliesTo is null, inherited), objectType, inherited));
        }

        return entries.Count == 0
            ? (null, task.Key == "read-laps" ? "Neither Windows LAPS nor legacy LAPS is in this forest's schema." : "None of its permissions exist in this forest's schema.")
            : (entries, null);
    }

    /// <summary>
    /// The entries custom permissions add for one trustee, with warnings for risky rights, or why they can't be planned.
    /// Secrets (passwords, LAPS and BitLocker keys, security answers and the like, and whatever the console never reads) can't
    /// be granted this way: their own tasks do that.
    /// </summary>
    public static (IReadOnlyList<AccessEntry> Entries, IReadOnlyList<string> Warnings, Refusal? Refusal) CustomEntries(
        AdminDelegationCustom custom, string sid, AccessNameCatalog names, IReadOnlySet<string> neverRead)
    {
        ArgumentNullException.ThrowIfNull(custom);
        ArgumentNullException.ThrowIfNull(names);
        ArgumentNullException.ThrowIfNull(neverRead);
        static (IReadOnlyList<AccessEntry>, IReadOnlyList<string>, Refusal?) Refuse(string message, string reason) =>
            ([], [], new Refusal(AdminDelegationErrorCodes.TaskUnavailable, message, reason));

        bool thisObject;
        Guid? inherited = null;
        switch (custom.AppliesTo)
        {
            case "this-and-descendants":
                thisObject = true;
                break;
            case "descendants":
                thisObject = false;
                break;
            case var scope when scope?.StartsWith("class:", StringComparison.Ordinal) == true && names.Class(scope[6..]) is { } schemaClass:
                thisObject = false;
                inherited = schemaClass.Id;
                break;
            default:
                return Refuse("Choose which objects the permissions apply to.", $"unknown scope {custom.AppliesTo}");
        }

        var flags = FlagsFor(thisObject, inherited);
        var general = 0;
        var typed = new Dictionary<Guid, int>();
        var warnings = new List<string>();
        foreach (var right in custom.Rights)
        {
            if (GeneralRights.FirstOrDefault(item => item.Key == right) is { Key: not null } known)
            {
                general |= known.Mask;
                if (known.Warning is { } warning)
                {
                    warnings.Add(warning);
                }

                continue;
            }

            var colon = right.IndexOf(':', StringComparison.Ordinal);
            var (kind, name) = colon > 0 ? (right[..colon], right[(colon + 1)..]) : (right, string.Empty);
            if (!SchemaNamePattern().IsMatch(name))
            {
                return Refuse("A custom permission isn't one SHIP knows.", $"unknown right {right}");
            }

            int mask;
            Guid id;
            switch (kind)
            {
                case "read" or "write":
                    if (IsSecret(name, neverRead))
                    {
                        return Refuse($"SHIP doesn't give rights on {name} this way: it holds secrets. Use the LAPS or BitLocker task where there is one.",
                            $"custom rights on secret attribute {name}");
                    }

                    mask = kind == "read" ? AccessRights.ReadProperty : AccessRights.WriteProperty;
                    if (names.Attribute(name) is { } attribute)
                    {
                        id = attribute.Id;
                    }
                    else if (names.Right(name) is { IsPropertySet: true } set)
                    {
                        // A property set grants every attribute in it, so it's refused when any of them holds secrets.
                        if (names.InSet(set.Id).FirstOrDefault(member => IsSecret(member.Name, neverRead)) is { } secret)
                        {
                            return Refuse($"SHIP doesn't give rights on {name} this way: it includes {secret.Name}, which holds secrets.",
                                $"custom rights on property set {name}, which includes secret attribute {secret.Name}");
                        }

                        id = set.Id;
                    }
                    else
                    {
                        return Refuse($"There's no attribute or property set called {name} in this forest.", $"unknown attribute {name}");
                    }

                    if (kind == "write" && (SecretGuards.Contains(name) || names.InSet(id).Any(member => SecretGuards.Contains(member.Name))))
                    {
                        return Refuse($"SHIP doesn't give rights to write {name} this way: it decides who may read secrets such as gMSA passwords.",
                            $"custom write of {name}, which guards a secret");
                    }

                    // A property set is as risky as the riskiest attribute in it (Public Information holds servicePrincipalName).
                    if (kind == "write" && (TakeoverAttributes.Contains(name) || names.InSet(id).Any(member => TakeoverAttributes.Contains(member.Name))))
                    {
                        warnings.Add($"Writing {name} can let them take over accounts or run code on computers.");
                    }

                    break;
                case "create" or "delete":
                    mask = kind == "create" ? AccessRights.CreateChild : AccessRights.DeleteChild;
                    if (names.Class(name) is not { } childClass)
                    {
                        return Refuse($"There's no class called {name} in this forest.", $"unknown class {name}");
                    }

                    id = childClass.Id;
                    break;
                case "right":
                    mask = AccessRights.ControlAccess;
                    if (names.Right(name) is not { IsExtendedRight: true } extended)
                    {
                        return Refuse($"There's no extended right called {name} in this forest.", $"unknown extended right {name}");
                    }

                    id = extended.Id;
                    if (ReplicationRights.Contains(id))
                    {
                        warnings.Add($"{extended.DisplayName} lets them read every password hash in the domain (DCSync).");
                    }

                    break;
                case "validated":
                    mask = AccessRights.Self;
                    if (names.Right(name) is not { IsValidatedWrite: true } validated)
                    {
                        return Refuse($"There's no validated write called {name} in this forest.", $"unknown validated write {name}");
                    }

                    id = validated.Id;
                    break;
                default:
                    return Refuse("A custom permission isn't one SHIP knows.", $"unknown right {right}");
            }

            typed[id] = typed.GetValueOrDefault(id) | mask;
        }

        var entries = new List<AccessEntry>();
        if (general != 0)
        {
            entries.Add(AccessEntry.Allow(sid, general, flags, null, inherited));
        }

        entries.AddRange(typed.Select(pair => AccessEntry.Allow(sid, pair.Value, flags, pair.Key, inherited)));
        return entries.Count == 0 ? Refuse("Choose at least one custom permission.", "no custom permissions") : (entries, warnings, null);
    }

    /// <summary>
    /// Why an allow entry is risky for whoever it's for, or null: full control, changing permissions or the owner, or
    /// replicating directory changes (DCSync), for an account that isn't an admin or the system.
    /// </summary>
    public static string? Danger(AccessEntry entry, bool isDomain)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (entry.IsDeny || SecurityIdentifiers.IsPrivileged(entry.Sid) ||
            entry.Sid is SecurityIdentifiers.CreatorOwner or SecurityIdentifiers.OwnerRights)
        {
            return null;
        }

        var mask = AccessRights.Map(entry.Mask);
        if (entry.ObjectType is null && (mask & AccessRights.FullControl) == AccessRights.FullControl)
        {
            return "Full control, for an account that isn't an admin.";
        }

        if ((mask & AccessRights.WriteDac) != 0)
        {
            return "Can change the permissions, so it can give itself anything.";
        }

        if ((mask & AccessRights.WriteOwner) != 0)
        {
            return "Can take ownership, then change the permissions.";
        }

        if ((mask & AccessRights.ControlAccess) != 0 &&
            (entry.ObjectType is { } right ? ReplicationRights.Contains(right) : isDomain))
        {
            return "Can replicate directory changes, which reads every password hash in the domain (DCSync).";
        }

        return null;
    }

    private static bool IsSecret(string name, IReadOnlySet<string> neverRead) =>
        neverRead.Contains(name) || name.StartsWith("pwm", StringComparison.OrdinalIgnoreCase) ||
        name.StartsWith("msLAPS-", StringComparison.OrdinalIgnoreCase) || name.StartsWith("msFVE-", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("nTSecurityDescriptor", StringComparison.OrdinalIgnoreCase);

    private static Guid? Resolve(string named, int mask, AccessNameCatalog names)
    {
        var colon = named.IndexOf(':', StringComparison.Ordinal);
        var (kind, name) = (named[..colon], named[(colon + 1)..]);
        return kind switch
        {
            "attribute" => names.Attribute(name)?.Id,
            "class" => names.Class(name)?.Id,
            "set" => names.Right(name) is { IsPropertySet: true } set ? set.Id : null,
            "right" when (mask & AccessRights.Self) != 0 => names.Right(name) is { IsValidatedWrite: true } validated ? validated.Id : null,
            "right" => names.Right(name) is { IsExtendedRight: true } right ? right.Id : null,
            _ => null,
        };
    }

    private static string Kind(string named) => named[..named.IndexOf(':', StringComparison.Ordinal)] switch
    {
        "attribute" => "The attribute",
        "class" => "The class",
        _ => "The right",
    };

    private static string Name(string named) => named[(named.IndexOf(':', StringComparison.Ordinal) + 1)..];

    [GeneratedRegex(@"\A[A-Za-z][A-Za-z0-9-]{0,127}\z", RegexOptions.CultureInvariant)]
    private static partial Regex SchemaNamePattern();
}
