using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.AdminDelegation;

/// <summary>
/// An estimate of what someone may do on an object, from its permissions and the SIDs that would be in their token: their
/// own, their groups' (tokenGroups), Everyone, Authenticated Users and SELF when the object is them or one of their groups
/// (AD puts the object's SID in place of SELF). Entries are evaluated in
/// order (the object's own deny entries, its own allow entries, then inherited ones), and the first entry that decides a
/// right wins, as Windows does. A right on everything (such as Write all properties) counts as denied when an entry denying it
/// for one attribute, class or extended right comes before the entry that allows it. The owner may always read and change
/// the permissions, unless an OWNER RIGHTS entry says otherwise. Privileges (such as Backup or Take ownership), claims, how
/// they sign in and conditional entries aren't known here, so it's labelled an estimate.
/// </summary>
public static class EffectiveAccess
{
    /// <summary>One right to estimate: each part (a right, limited to an object type or not) must be allowed.</summary>
    private sealed record Check(string Name, IReadOnlyList<(int Right, Guid? Type)> Parts);

    private static readonly Guid ResetPassword = new("00299570-246d-11d0-a768-00aa006e0529");

    /// <summary>The rights estimated for an object of <paramref name="kind"/>, and the decision for each.</summary>
    public static IReadOnlyList<(string Name, AdminEffectiveDecision Decision, AccessEntry? Because, bool ByOwnership)> Evaluate(
        SecurityDescriptorData descriptor, IReadOnlySet<string> sids, AdminObjectKind kind, AccessNameCatalog names)
    {
        ArgumentNullException.ThrowIfNull(descriptor);
        ArgumentNullException.ThrowIfNull(sids);
        ArgumentNullException.ThrowIfNull(names);
        var hasOwnerRights = descriptor.Entries.Any(entry => string.Equals(entry.Sid, SecurityIdentifiers.OwnerRights, StringComparison.OrdinalIgnoreCase));
        var isOwner = descriptor.Owner is { } owner && sids.Contains(owner);
        var effective = new HashSet<string>(sids, StringComparer.OrdinalIgnoreCase);
        if (isOwner && hasOwnerRights)
        {
            effective.Add(SecurityIdentifiers.OwnerRights);
        }

        return [.. Checks(kind, names).Select(check =>
        {
            var parts = check.Parts.Select(part => Decide(descriptor, effective, part.Right, part.Type, names, isOwner && !hasOwnerRights)).ToList();
            var denied = parts.FindIndex(part => part.Decision == AdminEffectiveDecision.Denied);
            if (denied >= 0)
            {
                return (check.Name, AdminEffectiveDecision.Denied, parts[denied].Because, false);
            }

            return parts.Exists(part => part.Decision == AdminEffectiveDecision.NotGranted)
                ? (check.Name, AdminEffectiveDecision.NotGranted, (AccessEntry?)null, false)
                : (check.Name, AdminEffectiveDecision.Allowed, parts[0].Because, parts[0].ByOwner);
        })];
    }
    private static (AdminEffectiveDecision Decision, AccessEntry? Because, bool ByOwner) Decide(
        SecurityDescriptorData descriptor, HashSet<string> sids, int right, Guid? type, AccessNameCatalog names, bool ownerImplicit)
    {
        if (ownerImplicit && right is AccessRights.ReadControl or AccessRights.WriteDac)
        {
            return (AdminEffectiveDecision.Allowed, null, true);
        }

        var propertySet = type is { } attribute ? names.Attribute(attribute)?.PropertySet : null;
        AccessEntry? specificDeny = null;
        var specificAllows = new HashSet<Guid>();
        foreach (var entry in descriptor.Entries)
        {
            if (entry.IsInheritOnly || !entry.IsKnownType || !sids.Contains(entry.Sid) || (AccessRights.Map(entry.Mask) & right) == 0)
            {
                continue;
            }

            // An entry limited to an object type only counts for that type (or the property set the attribute is in).
            if (entry.ObjectType is { } limited && (type is null || (limited != type && limited != propertySet)))
            {
                // A right on every attribute, class or extended right isn't whole when one of them was denied before it was
                // allowed (see Overridden).
                if (type is null && entry.IsAllow)
                {
                    specificAllows.Add(limited);
                }
                else if (type is null && specificDeny is null && !Overridden(limited, specificAllows, names))
                {
                    specificDeny = entry;
                }

                continue;
            }

            if (entry.IsAllow && specificDeny is not null)
            {
                return (AdminEffectiveDecision.Denied, specificDeny, false);
            }

            return (entry.IsDeny ? AdminEffectiveDecision.Denied : AdminEffectiveDecision.Allowed, entry, false);
        }

        return (AdminEffectiveDecision.NotGranted, null, false);
    }

    /// <summary>
    /// Whether a deny limited to <paramref name="type"/> comes too late to matter: it, its property set, or (for a property set
    /// the schema lists members of) every attribute in it was already allowed.
    /// </summary>
    private static bool Overridden(Guid type, HashSet<Guid> allowed, AccessNameCatalog names)
    {
        if (allowed.Contains(type) || (names.Attribute(type)?.PropertySet is { } set && allowed.Contains(set)))
        {
            return true;
        }

        var members = names.InSet(type).ToList();
        return members.Count > 0 && members.TrueForAll(member => allowed.Contains(member.Id));
    }

    private static IEnumerable<Check> Checks(AdminObjectKind kind, AccessNameCatalog names)
    {
        static (int, Guid?) General(int right) => (right, null);
        Guid? Attribute(string name) => names.Attribute(name)?.Id;

        yield return new Check("Full control", [.. AccessRights.Named.Where(right => (AccessRights.FullControl & right.Right) != 0).Select(right => General(right.Right))]);
        yield return new Check("Read all properties", [General(AccessRights.ReadProperty)]);
        yield return new Check("Write all properties", [General(AccessRights.WriteProperty)]);
        yield return new Check("List contents", [General(AccessRights.ListChildren)]);
        yield return new Check("Delete", [General(AccessRights.Delete)]);
        yield return new Check("Read permissions", [General(AccessRights.ReadControl)]);
        yield return new Check("Modify permissions", [General(AccessRights.WriteDac)]);
        yield return new Check("Modify owner", [General(AccessRights.WriteOwner)]);
        if (kind is AdminObjectKind.OrganizationalUnit or AdminObjectKind.Container or AdminObjectKind.Domain)
        {
            yield return new Check("Delete subtree", [General(AccessRights.DeleteTree)]);
            yield return new Check("Create all child objects", [General(AccessRights.CreateChild)]);
            yield return new Check("Delete all child objects", [General(AccessRights.DeleteChild)]);
            foreach (var child in new[] { "user", "group", "computer", "organizationalUnit" })
            {
                if (names.Class(child) is { } schemaClass)
                {
                    yield return new Check($"Create {child} objects", [(AccessRights.CreateChild, schemaClass.Id)]);
                }
            }
        }

        if (kind is AdminObjectKind.User or AdminObjectKind.Computer or AdminObjectKind.ServiceAccount)
        {
            yield return new Check("Reset password", [(AccessRights.ControlAccess, ResetPassword)]);
            yield return new Check("Change password", [(AccessRights.ControlAccess, ChangePasswordRights.ChangePassword)]);
            foreach (var (name, label) in new[]
                     {
                         ("pwdLastSet", "Write pwdLastSet (must change password)"), ("lockoutTime", "Write lockoutTime (unlock)"),
                         ("userAccountControl", "Write userAccountControl (enable, disable, account options)"),
                     })
            {
                if (Attribute(name) is { } id)
                {
                    yield return new Check(label, [(AccessRights.WriteProperty, id)]);
                }
            }
        }

        if (kind == AdminObjectKind.Group && Attribute("member") is { } member)
        {
            yield return new Check("Write member (change membership)", [(AccessRights.WriteProperty, member)]);
        }

        if (kind == AdminObjectKind.Computer)
        {
            foreach (var (name, label) in new[] { ("msLAPS-Password", "Read the Windows LAPS password"), ("ms-Mcs-AdmPwd", "Read the legacy LAPS password") })
            {
                if (Attribute(name) is { } id)
                {
                    yield return new Check(label, [(AccessRights.ReadProperty, id), (AccessRights.ControlAccess, id)]);
                }
            }
        }

        if (kind == AdminObjectKind.Domain)
        {
            foreach (var right in new[] { new Guid("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"), new Guid("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2") })
            {
                yield return new Check(names.Name(right), [(AccessRights.ControlAccess, right)]);
            }
        }
    }
}
