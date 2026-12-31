using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminCreate;

namespace Ship.Tests.Broker;

// Creating objects: adds to the small domain tree in FakeDirectory.AdminObjects, with the steps after an add (password,
// account flags, protection, undo) recorded and each one able to fail on request.
internal sealed partial class FakeDirectory : IAdminCreateDirectory
{
    bool IAdminCreateDirectory.IsAvailable => ObjectsAvailable || ObjectsLimited;

    /// <summary>Every add, password, finish, protect and delete, as "action target by admin".</summary>
    public List<string> CreateCalls { get; } = [];

    /// <summary>When set, the next add returns this instead of creating anything.</summary>
    public AdminAddOutcome? NextAddOutcome { get; set; }

    /// <summary>Steps after an add ("password", "finish", "protect") that return this outcome instead, or throw this exception.</summary>
    public Dictionary<string, object> FailSteps { get; } = new(StringComparer.Ordinal);

    /// <summary>When set, deleting an unfinished object returns this (or throws it).</summary>
    public object? DeleteOutcome { get; set; }

    /// <summary>The last object added, as sent.</summary>
    public AdminNewEntry? LastAdded { get; private set; }

    /// <summary>The DN of every object in the tree, to check what was created or removed.</summary>
    public IEnumerable<string> ObjectDistinguishedNames() => _objects.Select(item => item.DistinguishedName);

    public Task<IReadOnlyList<string>> UpnSuffixesAsync(CancellationToken cancellationToken) => Task.FromResult(UpnSuffixes);

    public Task<IReadOnlyList<AdminEntry>> FindAsync(DirectoryAccount admin, AdminLookup lookup, IReadOnlyCollection<string> attributes, CancellationToken cancellationToken)
    {
        RequestedAttributes.AddRange(attributes);
        var found = _objects.Where(item => lookup.DistinguishedName is { } dn
            ? string.Equals(item.DistinguishedName, dn, StringComparison.OrdinalIgnoreCase)
            : string.Equals(item.Text("sAMAccountName"), lookup.SamAccountName, StringComparison.OrdinalIgnoreCase));
        return Task.FromResult<IReadOnlyList<AdminEntry>>([.. found.Select(item => ToEntry(item, attributes, int.MaxValue))]);
    }

    public Task<IReadOnlySet<AdminNameField>> FindNameClashesAsync(AdminNameQuery query, CancellationToken cancellationToken)
    {
        bool Has(string name, string? value) => value is not null && _objects.Any(item =>
            item.Values.GetValueOrDefault(name)?.Contains(value, StringComparer.OrdinalIgnoreCase) == true);

        var suffixes = query.SignsIn ? UpnSuffixes : [];
        var clashes = new HashSet<AdminNameField>();
        if (query.Parent is { } parent && query.Name is { } name && _objects.Any(item =>
            string.Equals(Parent(item.DistinguishedName), parent, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(Ship.Broker.Core.DirectoryText.DistinguishedNames.FirstValue(item.DistinguishedName), name, StringComparison.OrdinalIgnoreCase)))
        {
            clashes.Add(AdminNameField.Name);
        }

        if (query.SamAccountName is { } sam && (Has("sAMAccountName", sam) || suffixes.Any(suffix => Has("userPrincipalName", $"{sam}@{suffix}"))))
        {
            clashes.Add(AdminNameField.SamAccountName);
        }

        if (query.UserPrincipalName is { } upn && (Has("userPrincipalName", upn) ||
            (upn.LastIndexOf('@') is var at and > 0 && suffixes.Contains(upn[(at + 1)..], StringComparer.OrdinalIgnoreCase) && Has("sAMAccountName", upn[..at]))))
        {
            clashes.Add(AdminNameField.UserPrincipalName);
        }

        if (query.Mail is { } mail && (Has("mail", mail) || Has("proxyAddresses", "smtp:" + mail)))
        {
            clashes.Add(AdminNameField.Mail);
        }

        return Task.FromResult<IReadOnlySet<AdminNameField>>(clashes);
    }

    /// <summary>New users inherit a deny of changing their own password from where they're created.</summary>
    public bool NewUsersCannotChangePassword { get; set; }

    private int _nextSid;

    /// <summary>New users also become accounts with recovery details (group membership), as they would be in AD; for the dev harness.</summary>
    public bool RegisterCreatedUsers { get; set; }

    public Task<AdminAddResult> AddAsync(DirectoryAccount admin, AdminNewEntry entry, CancellationToken cancellationToken)
    {
        CreateCalls.Add($"add {entry.DistinguishedName} by {admin.SamAccountName}");
        LastAdded = entry;
        if (NextAddOutcome is { } forced)
        {
            NextAddOutcome = null;
            return Task.FromResult(new AdminAddResult(forced));
        }

        if (Parent(entry.DistinguishedName) is not { } parent || _objects.All(item => !string.Equals(item.DistinguishedName, parent, StringComparison.OrdinalIgnoreCase)))
        {
            return Task.FromResult(new AdminAddResult(AdminAddOutcome.ParentNotFound));
        }

        if (_objects.Any(item => string.Equals(item.DistinguishedName, entry.DistinguishedName, StringComparison.OrdinalIgnoreCase)))
        {
            return Task.FromResult(new AdminAddResult(AdminAddOutcome.AlreadyExists));
        }

        string[] classes = entry.ObjectClass switch
        {
            "user" => ["top", "person", "organizationalPerson", "user"],
            "computer" => ["top", "person", "organizationalPerson", "user", "computer"],
            "contact" => ["top", "person", "organizationalPerson", "contact"],
            var other => ["top", other],
        };
        var id = Guid.NewGuid();
        var created = Make(id, entry.DistinguishedName, classes);
        if (NewUsersCannotChangePassword && entry.ObjectClass == "user")
        {
            CannotChangePassword.Add(id);
        }

        foreach (var (name, values) in entry.Attributes)
        {
            created.Values[name] = [.. values];
        }

        // Like AD, every new security principal gets a SID.
        if (entry.ObjectClass is "user" or "computer" or "group" && !created.Values.ContainsKey("objectSid"))
        {
            created.Values["objectSid"] = [$"{DomainSid}-{90_000 + Interlocked.Increment(ref _nextSid)}"];
        }

        _objects.Add(created);
        if (RegisterCreatedUsers && entry.ObjectClass == "user" && created.Text("sAMAccountName") is { } sam)
        {
            var sid = created.Text("objectSid")!;
            Replace(new DirectoryAccount(sid, sam, created.Text("userPrincipalName") ?? sam, created.Text("displayName") ?? sam, entry.DistinguishedName, true, id));
            Recovery[sid] = (null, 0, [DomainUsers]);
        }

        return Task.FromResult(new AdminAddResult(AdminAddOutcome.Created, id));
    }

    public Task<AdminChangeOutcome> SetPasswordAsync(DirectoryAccount admin, Guid target, string password, CancellationToken cancellationToken) =>
        Step($"password {target} by {admin.SamAccountName}", () =>
        {
            if (password.Length < Policy.MinimumLength)
            {
                return AdminChangeOutcome.PasswordRejected;
            }

            ResetPasswords[target] = password;
            return AdminChangeOutcome.Done;
        });

    public Task<AdminChangeOutcome> FinishUserAsync(DirectoryAccount admin, Guid target, int currentFlags, int newFlags, bool mustChangePassword, CancellationToken cancellationToken) =>
        Step($"finish {target} by {admin.SamAccountName}", () =>
        {
            var item = Object(target);
            if (item.Text("userAccountControl") != currentFlags.ToString(System.Globalization.CultureInfo.InvariantCulture))
            {
                return AdminChangeOutcome.Conflict;
            }

            item.Values["userAccountControl"] = [newFlags.ToString(System.Globalization.CultureInfo.InvariantCulture)];
            if (mustChangePassword)
            {
                item.Values["pwdLastSet"] = ["0"];
            }

            return AdminChangeOutcome.Done;
        });

    public Task<AdminChangeOutcome> ProtectFromDeletionAsync(DirectoryAccount admin, Guid target, CancellationToken cancellationToken) =>
        Step($"protect {target} by {admin.SamAccountName}", () =>
        {
            Object(target).ProtectedFromDeletion = true;
            return AdminChangeOutcome.Done;
        });

    public Task<AdminChangeOutcome> DenyChildDeletionAsync(DirectoryAccount admin, Guid parent, CancellationToken cancellationToken) =>
        Step($"protect-parent {parent} by {admin.SamAccountName}", () =>
        {
            Object(parent).Values["denyDeleteChild"] = ["Everyone"];
            return AdminChangeOutcome.Done;
        });

    public Task<AdminChangeOutcome> DeleteAsync(DirectoryAccount admin, Guid target, CancellationToken cancellationToken)
    {
        CreateCalls.Add($"delete {target} by {admin.SamAccountName}");
        switch (DeleteOutcome)
        {
            case Exception ex:
                throw ex;
            case AdminChangeOutcome outcome:
                return Task.FromResult(outcome);
        }

        return Task.FromResult(_objects.RemoveAll(item => item.Id == target) > 0 ? AdminChangeOutcome.Done : AdminChangeOutcome.NotFound);
    }

    private Task<AdminChangeOutcome> Step(string call, Func<AdminChangeOutcome> apply)
    {
        CreateCalls.Add(call);
        return FailSteps.GetValueOrDefault(call.Split(' ')[0]) switch
        {
            Exception ex => throw ex,
            AdminChangeOutcome outcome => Task.FromResult(outcome),
            _ => Task.FromResult(apply()),
        };
    }
}
