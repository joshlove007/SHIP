using System.Globalization;
using System.Text.RegularExpressions;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.RecycleBin;

namespace Ship.Tests.Broker;

// The AD Recycle Bin: with it on, a deleted object (and everything a tree delete takes with it) moves to CN=Deleted Objects
// with its attributes, a mangled name and its last known parent, and its links (group memberships, manager) are put aside
// until it's restored, as in AD. With it off, deleted objects are simply gone.
internal sealed partial class FakeDirectory : IRecycleBinDirectory
{
    public const string DeletedObjectsDn = "CN=Deleted Objects," + DomainDn;

    private readonly List<FakeObject> _deleted = [];
    private readonly Dictionary<Guid, Guid?> _lastKnownParents = [];
    private readonly Dictionary<Guid, List<(Guid Holder, string Attribute)>> _deactivatedLinks = [];

    /// <summary>False: whether the Recycle Bin is on can't be read.</summary>
    public bool RecycleBinReadable { get; set; } = true;

    public long? DeletedObjectLifetime { get; set; } = 180;

    public long? TombstoneLifetime { get; set; } = 180;

    /// <summary>False: CN=Directory Service can't be read, so the lifetimes are unknown.</summary>
    public bool LifetimesReadable { get; set; } = true;

    /// <summary>False: the admin can't list Deleted Objects (by default only Domain Admins can).</summary>
    public bool DeletedObjectsVisible { get; set; } = true;

    /// <summary>The filters the core searched Deleted Objects with.</summary>
    public List<string> DeletedSearches { get; } = [];

    /// <summary>What restoring these objects returns instead of restoring them (for example AccessDenied).</summary>
    public Dictionary<Guid, AdminChangeOutcome> RestoreOutcomes { get; } = [];

    public IReadOnlyList<FakeObject> DeletedObjects => _deleted;

    public FakeObject DeletedObject(Guid id) => _deleted.Single(item => item.Id == id);

    public bool IsDeleted(Guid id) => _deleted.Any(item => item.Id == id);

    /// <summary>Deletes an object (and what's inside it) as if it happened at <paramref name="when"/>.</summary>
    public void MarkDeleted(Guid id, DateTimeOffset when)
    {
        var deleted = Object(id);
        Remove(deleted, [.. _objects.Where(item => item != deleted && Ship.Broker.Core.AdminLifecycle.AdminLifecycleText.IsAtOrUnder(item.DistinguishedName, deleted.DistinguishedName))], when);
    }

    /// <summary>Recycles a deleted object, as AD does once its deleted object lifetime is over: most attributes go, and it can't be restored.</summary>
    public void Recycle(Guid id)
    {
        var item = DeletedObject(id);
        var kept = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "objectGUID", "objectClass", "objectSid", "sAMAccountName", "name", "isDeleted", "msDS-LastKnownRDN", "whenChanged" };
        foreach (var name in item.Values.Keys.Where(name => !kept.Contains(name)).ToList())
        {
            item.Values.Remove(name);
        }

        item.Values["isRecycled"] = ["TRUE"];
        _deactivatedLinks.Remove(id);
    }

    public Task<RecycleBinState> ReadStateAsync(DirectoryAccount admin, CancellationToken cancellationToken) =>
        Task.FromResult(new RecycleBinState(RecycleBinReadable ? RecycleBinEnabled : null, DeletedObjectLifetime, TombstoneLifetime, LifetimesReadable, DomainDn));

    public Task<AdminEntryPage?> SearchDeletedAsync(DirectoryAccount admin, string ldapFilter, IReadOnlyList<string> attributes, int maxEntries, CancellationToken cancellationToken)
    {
        ActAs(admin);
        DeletedSearches.Add(ldapFilter);
        RequestedAttributes.AddRange(attributes);
        if (!DeletedObjectsVisible)
        {
            return Task.FromResult<AdminEntryPage?>(null);
        }

        var matches = _deleted.Where(item => MatchesDeleted(item, ldapFilter)).ToList();
        return Task.FromResult<AdminEntryPage?>(new AdminEntryPage([.. matches.Take(maxEntries).Select(item => DeletedEntry(item, attributes))], matches.Count > maxEntries));
    }

    public Task<AdminEntry?> ReadDeletedAsync(DirectoryAccount admin, Guid id, IReadOnlyList<string> attributes, CancellationToken cancellationToken)
    {
        ActAs(admin);
        RequestedAttributes.AddRange(attributes);
        var found = _deleted.FirstOrDefault(item => item.Id == id) ?? _objects.FirstOrDefault(item => item.Id == id && !HiddenFromAdmins.Contains(id));
        return Task.FromResult(found is null ? null : DeletedEntry(found, attributes));
    }

    /// <summary>True: a deleted object's memberships can't be read.</summary>
    public bool DeletedMembershipsUnreadable { get; set; }

    public Task<IReadOnlyList<string>?> ReadDeletedMemberOfAsync(DirectoryAccount admin, Guid id, string deletedDistinguishedName, CancellationToken cancellationToken)
    {
        ActAs(admin);
        return Task.FromResult<IReadOnlyList<string>?>(DeletedMembershipsUnreadable ? null :
        [
            .. (_deactivatedLinks.GetValueOrDefault(id) ?? []).Where(link => link.Attribute == "member")
                .Select(link => _objects.Concat(_deleted).First(holder => holder.Id == link.Holder))
                .Select(holder => $"<GUID={holder.Id:D}>;{holder.DistinguishedName}"),
        ]);
    }

    public Task<AdminChangeOutcome> RestoreAsync(DirectoryAccount admin, Guid id, string newDistinguishedName, CancellationToken cancellationToken)
    {
        ActAs(admin);
        LifecycleCalls.Add($"restore {id} to {newDistinguishedName} by {admin.SamAccountName}");
        if (Forced() is { } forced)
        {
            return Task.FromResult(forced);
        }

        if (RestoreOutcomes.TryGetValue(id, out var planned))
        {
            return Task.FromResult(planned);
        }

        if (_deleted.FirstOrDefault(item => item.Id == id) is not { } restored)
        {
            return Task.FromResult(AdminChangeOutcome.NotFound);
        }

        if (restored.Text("isRecycled") == "TRUE")
        {
            return Task.FromResult(AdminChangeOutcome.ValueRejected);
        }

        if (!_objects.Any(item => string.Equals(item.DistinguishedName, Parent(newDistinguishedName), StringComparison.OrdinalIgnoreCase)))
        {
            return Task.FromResult(AdminChangeOutcome.NotFound);
        }

        if (_objects.Any(item => string.Equals(item.DistinguishedName, newDistinguishedName, StringComparison.OrdinalIgnoreCase)))
        {
            return Task.FromResult(AdminChangeOutcome.NameTaken);
        }

        _deleted.Remove(restored);
        restored.DistinguishedName = newDistinguishedName;
        restored.Values.Remove("isDeleted");
        restored.Values.Remove("msDS-LastKnownRDN");
        restored.Values["name"] = [DistinguishedNames.FirstValue(newDistinguishedName)];
        _objects.Add(restored);
        foreach (var (holder, attribute) in _deactivatedLinks.GetValueOrDefault(id) ?? [])
        {
            if (_objects.FirstOrDefault(item => item.Id == holder) is { } live)
            {
                Add(live, attribute, newDistinguishedName);
            }
        }

        _deactivatedLinks.Remove(id);
        _lastKnownParents.Remove(id);
        return Task.FromResult(AdminChangeOutcome.Done);
    }

    // Removes the object and what's inside it, links and all; with the Recycle Bin on, each is kept in Deleted Objects.
    private void Remove(FakeObject deleted, IReadOnlyList<FakeObject> inside, DateTimeOffset when)
    {
        var all = inside.Append(deleted).ToList();
        var parents = all.ToDictionary(item => item.Id,
            item => _objects.FirstOrDefault(parent => string.Equals(parent.DistinguishedName, Parent(item.DistinguishedName), StringComparison.OrdinalIgnoreCase))?.Id);
        foreach (var item in all)
        {
            var oldDn = item.DistinguishedName;
            var links = _objects.SelectMany(holder => holder.Values.Where(pair => pair.Value.Contains(oldDn, StringComparer.OrdinalIgnoreCase)).Select(pair => (holder.Id, pair.Key))).ToList();
            _objects.Remove(item);
            Relink(oldDn, null);
            if (!RecycleBinEnabled)
            {
                continue;
            }

            var rdnType = oldDn[..oldDn.IndexOf('=', StringComparison.Ordinal)];
            var name = DistinguishedNames.FirstValue(oldDn);
            item.DistinguishedName = $"{rdnType}={RelativeDistinguishedName.EscapeValue(name)}\\0ADEL:{item.Id:D},{DeletedObjectsDn}";
            item.Values["isDeleted"] = ["TRUE"];
            item.Values["msDS-LastKnownRDN"] = [name];
            item.Values["whenChanged"] = [when.UtcDateTime.ToString("yyyyMMddHHmmss'.0Z'", CultureInfo.InvariantCulture)];
            _lastKnownParents[item.Id] = parents[item.Id];
            _deactivatedLinks[item.Id] = links;
            _deleted.Add(item);
        }
    }

    // lastKnownParent links to the parent object, so it follows it: its DN now, deleted or not.
    private AdminEntry DeletedEntry(FakeObject item, IReadOnlyList<string> attributes)
    {
        var entry = ToEntry(item, attributes.Where(name => !name.Equals("lastKnownParent", StringComparison.OrdinalIgnoreCase)), int.MaxValue);
        var parentId = _lastKnownParents.GetValueOrDefault(item.Id);
        var parentDn = _objects.Concat(_deleted).FirstOrDefault(parent => parent.Id == parentId)?.DistinguishedName;
        if (parentDn is null || !attributes.Contains("lastKnownParent", StringComparer.OrdinalIgnoreCase))
        {
            return entry;
        }

        return new AdminEntry(entry.DistinguishedName, entry.Attributes.Append(
            new KeyValuePair<string, AdminEntryValues>("lastKnownParent", new AdminEntryValues([System.Text.Encoding.UTF8.GetBytes($"<GUID={parentId:D}>;{parentDn}")]))));
    }

    // Enough of the filters RecycleBinText builds: the kind and the text typed.
    private static bool MatchesDeleted(FakeObject item, string filter)
    {
        var classes = item.Values.GetValueOrDefault("objectClass") ?? [];
        bool Is(string name) => classes.Contains(name, StringComparer.OrdinalIgnoreCase);
        var kind = filter switch
        {
            _ when filter.Contains("(!(objectClass=computer))", StringComparison.Ordinal) => Is("user") && !Is("computer"),
            _ when filter.Contains("(|(objectClass=user)(objectClass=group)", StringComparison.Ordinal) => Is("user") || Is("group") || Is("contact") || Is("organizationalUnit"),
            _ when filter.Contains("(objectClass=computer)", StringComparison.Ordinal) => Is("computer"),
            _ when filter.Contains("(objectClass=group)", StringComparison.Ordinal) => Is("group"),
            _ when filter.Contains("(objectClass=contact)", StringComparison.Ordinal) => Is("contact"),
            _ when filter.Contains("(objectClass=organizationalUnit)", StringComparison.Ordinal) => Is("organizationalUnit"),
            _ => false,
        };
        if (!kind || item.Text("isDeleted") != "TRUE")
        {
            return false;
        }

        var text = DeletedText().Match(filter);
        if (!text.Success)
        {
            return true;
        }

        var value = Regex.Replace(text.Groups[1].Value, @"\\([0-9a-fA-F]{2})", match => ((char)Convert.ToByte(match.Groups[1].Value, 16)).ToString());
        return DeletedSearchAttributes.Any(name => item.Text(name)?.Contains(value, StringComparison.OrdinalIgnoreCase) == true);
    }

    private static readonly string[] DeletedSearchAttributes = ["msDS-LastKnownRDN", "sAMAccountName", "displayName"];

    [GeneratedRegex(@"\(msDS-LastKnownRDN=\*(.*?)\*\)", RegexOptions.CultureInvariant)]
    private static partial Regex DeletedText();
}
