using System.Globalization;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminLifecycle;
using Ship.Broker.Core.DirectoryText;

namespace Ship.Tests.Broker;

// Copying users and renaming, moving and deleting objects, over the small domain tree of FakeDirectory.AdminObjects: DNs
// change with renames and moves (everything inside an OU moves with it), and a tree delete removes what's inside.
internal sealed partial class FakeDirectory : IAdminLifecycleDirectory
{
    /// <summary>Every lifecycle change made on behalf of an admin: "action target by admin-sam".</summary>
    public List<string> LifecycleCalls { get; } = [];

    /// <summary>Passwords set on users the console created, by objectGUID.</summary>
    public Dictionary<Guid, (string Password, bool MustChange)> InitialPasswords { get; } = [];

    public bool RecycleBinEnabled { get; set; } = true;

    /// <summary>When set, the next move, rename or delete returns this instead of being applied.</summary>
    public AdminChangeOutcome? NextLifecycleOutcome { get; set; }

    /// <summary>When set, the next enable of a new user returns this instead of being applied.</summary>
    public AdminChangeOutcome? NextEnableOutcome { get; set; }

    private int _nextCreated = 50_000;

    /// <summary>The attributes of the last user created, as sent.</summary>
    public IReadOnlyList<AdminModification>? LastCreateAttributes { get; private set; }

    /// <summary>The single value the last create sent for <paramref name="name"/>.</summary>
    public byte[] LastCreate(string name) => LastCreateAttributes!.Single(attribute => attribute.Name == name).Add.Single();

    public Task<IReadOnlyList<string>> UpnSuffixesAsync(CancellationToken cancellationToken) => Task.FromResult(UpnSuffixes);

    public Task<bool> IsNameTakenAsync(AdminNameCheck check, CancellationToken cancellationToken)
    {
        var sams = new List<string>();
        var upns = new List<string>();
        if (check.SamAccountName is { } sam)
        {
            sams.Add(sam);
            upns.AddRange(UpnSuffixes.Select(suffix => $"{sam}@{suffix}"));
        }

        if (check.UserPrincipalName is { } upn)
        {
            upns.Add(upn);
            var at = upn.LastIndexOf('@');
            if (at > 0 && UpnSuffixes.Contains(upn[(at + 1)..], StringComparer.OrdinalIgnoreCase))
            {
                sams.Add(upn[..at]);
            }
        }

        var taken = _objects.Any(item => item.Id != check.Except &&
            (sams.Contains(item.Text("sAMAccountName") ?? string.Empty, StringComparer.OrdinalIgnoreCase) ||
             upns.Contains(item.Text("userPrincipalName") ?? string.Empty, StringComparer.OrdinalIgnoreCase))) ||
            _accounts.Any(account => sams.Contains(account.SamAccountName, StringComparer.OrdinalIgnoreCase) || upns.Contains(account.UserPrincipalName, StringComparer.OrdinalIgnoreCase));
        return Task.FromResult(taken);
    }

    public Task<AdminCreateResult> CreateUserAsync(
        DirectoryAccount admin, string containerDn, string rdn, IReadOnlyList<AdminModification> attributes, CancellationToken cancellationToken)
    {
        var dn = $"{rdn},{containerDn}";
        LifecycleCalls.Add($"create {dn} by {admin.SamAccountName}");
        LastCreateAttributes = attributes;
        if (_objects.Any(item => string.Equals(item.DistinguishedName, dn, StringComparison.OrdinalIgnoreCase)))
        {
            return Task.FromResult(new AdminCreateResult(AdminChangeOutcome.NameTaken, null));
        }

        if (_objects.All(item => !string.Equals(item.DistinguishedName, containerDn, StringComparison.OrdinalIgnoreCase)))
        {
            return Task.FromResult(new AdminCreateResult(AdminChangeOutcome.NotFound, null));
        }

        var number = Interlocked.Increment(ref _nextCreated);
        var id = ObjectId(number);
        var item = Make(id, dn, ["top", "person", "organizationalPerson", "user"], ("objectSid", $"{DomainSid}-{number}"), ("primaryGroupID", "513"));
        foreach (var attribute in attributes.Where(attribute => attribute.Name != "objectClass"))
        {
            item.Values[attribute.Name] = [.. attribute.Add.Select(System.Text.Encoding.UTF8.GetString)];
        }

        _objects.Add(item);
        return Task.FromResult(new AdminCreateResult(AdminChangeOutcome.Done, id));
    }

    /// <summary>Like a DC with <see cref="Policy"/>: too short, or containing the username, is refused.</summary>
    public Task<AdminChangeOutcome> SetInitialPasswordAsync(DirectoryAccount admin, Guid user, string password, bool mustChange, CancellationToken cancellationToken)
    {
        LifecycleCalls.Add($"password {user} by {admin.SamAccountName}");
        var item = _objects.FirstOrDefault(found => found.Id == user);
        if (item is null)
        {
            return Task.FromResult(AdminChangeOutcome.NotFound);
        }

        if (password.Length < Policy.MinimumLength || password.Contains(item.Text("sAMAccountName") ?? "\0", StringComparison.OrdinalIgnoreCase))
        {
            return Task.FromResult(AdminChangeOutcome.PasswordRejected);
        }

        InitialPasswords[user] = (password, mustChange);
        item.Values["pwdLastSet"] = [mustChange ? "0" : "134094816000000000"];
        return Task.FromResult(AdminChangeOutcome.Done);
    }

    public Task<AdminChangeOutcome> EnableAsync(DirectoryAccount admin, Guid user, CancellationToken cancellationToken)
    {
        LifecycleCalls.Add($"enable {user} by {admin.SamAccountName}");
        if (NextEnableOutcome is { } forced)
        {
            NextEnableOutcome = null;
            return Task.FromResult(forced);
        }

        var item = _objects.First(found => found.Id == user);
        var flags = long.Parse(item.Text("userAccountControl")!, CultureInfo.InvariantCulture);
        item.Values["userAccountControl"] = [(flags & ~0x2L).ToString(CultureInfo.InvariantCulture)];
        return Task.FromResult(AdminChangeOutcome.Done);
    }

    public Task<AdminChangeOutcome> MoveAsync(DirectoryAccount admin, Guid target, string newRdn, string? newParentDn, CancellationToken cancellationToken)
    {
        ActAs(admin);
        LifecycleCalls.Add($"{(newParentDn is null ? "rename" : "move")} {target} to {newRdn}{(newParentDn is null ? null : "," + newParentDn)} by {admin.SamAccountName}");
        if (Forced() is { } forced)
        {
            return Task.FromResult(forced);
        }

        if (_objects.FirstOrDefault(item => item.Id == target) is not { } moved)
        {
            return Task.FromResult(AdminChangeOutcome.NotFound);
        }

        var oldDn = moved.DistinguishedName;
        var parent = newParentDn ?? AdminLifecycleText.Parent(oldDn)!;
        var newDn = $"{newRdn},{parent}";
        if (!string.Equals(newDn, oldDn, StringComparison.OrdinalIgnoreCase) &&
            _objects.Any(item => string.Equals(item.DistinguishedName, newDn, StringComparison.OrdinalIgnoreCase)))
        {
            return Task.FromResult(AdminChangeOutcome.NameTaken);
        }

        // Everything inside moves with it, and links to it (member, managedBy) follow, as in AD.
        foreach (var item in _objects.Where(item => AdminLifecycleText.IsAtOrUnder(item.DistinguishedName, oldDn)).ToList())
        {
            var renamed = item.DistinguishedName[..^oldDn.Length] + newDn;
            Relink(item.DistinguishedName, renamed);
            item.DistinguishedName = renamed;
        }

        moved.Values["name"] = [DistinguishedNames.FirstValue(newDn)];
        return Task.FromResult(AdminChangeOutcome.Done);
    }

    public Task<AdminChangeOutcome> DeleteAsync(DirectoryAccount admin, Guid target, bool subtree, CancellationToken cancellationToken)
    {
        LifecycleCalls.Add($"{(subtree ? "tree delete" : "delete")} {target} by {admin.SamAccountName}");
        if (Forced() is { } forced)
        {
            return Task.FromResult(forced);
        }

        if (_objects.FirstOrDefault(item => item.Id == target) is not { } deleted)
        {
            return Task.FromResult(AdminChangeOutcome.NotFound);
        }

        var inside = _objects.Where(item => item != deleted && AdminLifecycleText.IsAtOrUnder(item.DistinguishedName, deleted.DistinguishedName)).ToList();
        if (inside.Count > 0 && !subtree)
        {
            return Task.FromResult(AdminChangeOutcome.ValueRejected);
        }

        foreach (var item in inside.Append(deleted))
        {
            _objects.Remove(item);
            Relink(item.DistinguishedName, null);
        }

        return Task.FromResult(AdminChangeOutcome.Done);
    }

    public Task<AdminSubtree> ReadSubtreeAsync(Guid root, string ldapFilter, IReadOnlyList<string> attributes, int maxEntries, CancellationToken cancellationToken)
    {
        // As the broker: everything inside, hidden from admins or not. The filter only narrows what AD returns; the core
        // checks every entry the same way, so returning everything is what a superset filter would.
        SubtreeFilters.Add(ldapFilter);
        RequestedAttributes.AddRange(attributes);
        if (_objects.FirstOrDefault(item => item.Id == root) is not { } top)
        {
            return Task.FromResult(new AdminSubtree([], false));
        }

        var inside = _objects.Where(item => item != top && AdminLifecycleText.IsAtOrUnder(item.DistinguishedName, top.DistinguishedName)).ToList();
        return Task.FromResult(new AdminSubtree(
            [.. inside.Take(maxEntries).Select(item => new AdminSubtreeEntry(ToEntry(item, attributes, int.MaxValue), item.ProtectedFromDeletion ?? false))],
            inside.Count > maxEntries));
    }

    /// <summary>The filters the core asked for what's inside an object with.</summary>
    public List<string> SubtreeFilters { get; } = [];

    /// <summary>Objects admins can't see (reads and searches as an admin skip them); the broker still can.</summary>
    public HashSet<Guid> HiddenFromAdmins { get; } = [];

    public Task<AdminChangeOutcome> ClearDeletionProtectionAsync(DirectoryAccount admin, Guid target, CancellationToken cancellationToken)
    {
        LifecycleCalls.Add($"unprotect {target} by {admin.SamAccountName}");
        if (_objects.FirstOrDefault(item => item.Id == target) is not { } found)
        {
            return Task.FromResult(AdminChangeOutcome.NotFound);
        }

        found.ProtectedFromDeletion = false;
        return Task.FromResult(AdminChangeOutcome.Done);
    }

    public Task<bool?> IsRecycleBinEnabledAsync(DirectoryAccount admin, CancellationToken cancellationToken) => Task.FromResult<bool?>(RecycleBinEnabled);

    /// <summary>Adds a plain container (objectClass container), anywhere, including outside the domain partition.</summary>
    public Guid AddContainer(string distinguishedName)
    {
        var id = ObjectId(Interlocked.Increment(ref _nextCreated));
        _objects.Add(Container(id, distinguishedName, "container"));
        return id;
    }

    /// <summary>Adds an object of a class SHIP doesn't know, such as BitLocker recovery information under a computer.</summary>
    public Guid AddChildObject(string distinguishedName, string objectClass)
    {
        var id = ObjectId(Interlocked.Increment(ref _nextCreated));
        _objects.Add(Make(id, distinguishedName, ["top", objectClass]));
        return id;
    }

    /// <summary>Adds a plain OU, for tests that need somewhere empty or deep.</summary>
    public Guid AddOu(string distinguishedName, bool protectedFromDeletion = false)
    {
        var id = ObjectId(Interlocked.Increment(ref _nextCreated));
        _objects.Add(Container(id, distinguishedName, "organizationalUnit"));
        Object(id).ProtectedFromDeletion = protectedFromDeletion;
        return id;
    }

    /// <summary>Adds a user to the object tree (not the users list of the user pages), for subtree tests.</summary>
    public Guid AddObjectUser(string distinguishedName, string sam, bool isProtected = false)
    {
        var number = Interlocked.Increment(ref _nextCreated);
        var id = ObjectId(number);
        _objects.Add(UserObject(id, distinguishedName, DistinguishedNames.FirstValue(distinguishedName), sam, $"-{number}", isProtected));
        return id;
    }

    private AdminChangeOutcome? Forced()
    {
        if (NextLifecycleOutcome is not { } forced)
        {
            return null;
        }

        NextLifecycleOutcome = null;
        return forced;
    }

    /// <summary>
    /// Like S4U on a DC, which signs in as sAMAccountName@domain: once the admin's own entry has another sAMAccountName,
    /// acting as the old one fails.
    /// </summary>
    private void ActAs(DirectoryAccount admin)
    {
        if (_objects.FirstOrDefault(item => string.Equals(item.Text("objectSid"), admin.Sid, StringComparison.OrdinalIgnoreCase)) is { } entry &&
            !string.Equals(entry.Text("sAMAccountName"), admin.SamAccountName, StringComparison.OrdinalIgnoreCase))
        {
            throw new System.Security.SecurityException($"No account named {admin.SamAccountName} to act as.");
        }
    }

    private void Relink(string oldDn, string? newDn)
    {
        foreach (var item in _objects)
        {
            foreach (var values in item.Values.Values)
            {
                for (var i = values.Count - 1; i >= 0; i--)
                {
                    if (string.Equals(values[i], oldDn, StringComparison.OrdinalIgnoreCase))
                    {
                        if (newDn is null)
                        {
                            values.RemoveAt(i);
                        }
                        else
                        {
                            values[i] = newDn;
                        }
                    }
                }
            }
        }
    }
}
