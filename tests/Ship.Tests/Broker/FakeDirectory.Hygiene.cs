using System.Globalization;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Hygiene;
using Ship.Broker.Core.People;
using Ship.Channel;
using Ship.Ldap.Filters;

namespace Ship.Tests.Broker;

// Scheduled stale account cleanup, with the broker's rights: searches run the core's filters against every object (nothing is
// hidden from the broker), and the two changes it makes are recorded. Disabling swaps userAccountControl exactly, so a value
// changed meanwhile is a conflict, as in Active Directory.
internal sealed partial class FakeDirectory : ICleanupDirectory
{
    /// <summary>Every cleanup change: "disable {id}" or "move {id} to {parent}".</summary>
    public List<string> CleanupCalls { get; } = [];

    /// <summary>Each cleanup search: the bases (empty: the domain) and the filter.</summary>
    public List<(IReadOnlyList<string> Bases, string Filter)> CleanupSearches { get; } = [];

    /// <summary>Runs before the next read of one object by a cleanup run (its final read before a change).</summary>
    public Action? BeforeNextCleanupRead { get; set; }

    /// <summary>Runs before the next cleanup change, so a test can change the object meanwhile.</summary>
    public Action? BeforeNextCleanupChange { get; set; }

    /// <summary>Adds a user (or computer) for stale account tests, with when it was created and its sign-in attributes.</summary>
    public FakeObject AddStale(int number, string name, string sam, DateTimeOffset? created, DateTimeOffset? lastLogonTimestamp = null,
        string container = "OU=Staff," + DomainDn, int userAccountControl = 0x200, bool computer = false, DateTimeOffset? lastLogon = null)
    {
        var item = computer
            ? Make(ObjectId(70_000 + number), $"CN={name},{container}", ["top", "person", "organizationalPerson", "user", "computer"],
                ("sAMAccountName", sam + "$"), ("objectSid", $"{DomainSid}-{80_000 + number}"), ("dNSHostName", $"{name.ToLowerInvariant()}.example.test"),
                ("primaryGroupID", "515"))
            : UserObject(ObjectId(70_000 + number), $"CN={name},{container}", name, sam, $"-{80_000 + number}");
        item.Values["userAccountControl"] = [(computer ? userAccountControl | 0x1000 : userAccountControl).ToString(CultureInfo.InvariantCulture)];
        if (created is { } made)
        {
            item.Values["whenCreated"] = [made.UtcDateTime.ToString("yyyyMMddHHmmss'.0Z'", CultureInfo.InvariantCulture)];
        }

        if (lastLogonTimestamp is { } replicated)
        {
            item.Values["lastLogonTimestamp"] = [replicated.UtcDateTime.ToFileTimeUtc().ToString(CultureInfo.InvariantCulture)];
        }

        if (lastLogon is { } local)
        {
            item.Values["lastLogon"] = [local.UtcDateTime.ToFileTimeUtc().ToString(CultureInfo.InvariantCulture)];
        }

        _objects.Add(item);
        return item;
    }

    /// <summary>Gives every user and computer there is now a recent replicated sign-in, so only the ones a test adds are stale.</summary>
    public void MarkAllSignedIn(DateTimeOffset when)
    {
        foreach (var item in _objects.Where(item => AdminObjectText.KindOf(item.Values.GetValueOrDefault("objectClass") ?? []) is AdminObjectKind.User or AdminObjectKind.Computer))
        {
            item.Values["lastLogonTimestamp"] = [when.UtcDateTime.ToFileTimeUtc().ToString(CultureInfo.InvariantCulture)];
        }
    }

    public bool FailCleanupSearches { get; set; }

    public Task<AdminEntryPage> SearchAsync(IReadOnlyList<string> baseDns, string ldapFilter, IReadOnlyList<string> attributes, int maxEntries, CancellationToken cancellationToken)
    {
        CleanupSearches.Add((baseDns, ldapFilter));
        if (FailCleanupSearches)
        {
            throw new InvalidOperationException("the directory didn't answer");
        }

        var filter = LdapFilterParser.Parse(ldapFilter);
        // Bases compared the way the directory does, so one written with hex escapes finds the same objects.
        var matches = (SearchesEachBase && baseDns.Count > 0
            ? baseDns.SelectMany(dn => _objects.Where(item => Ship.Core.Directory.LdapDn.IsWithin(item.DistinguishedName, dn) && Matches(item, filter)))
            : _objects.Where(item => (baseDns.Count == 0 || baseDns.Any(dn => Ship.Core.Directory.LdapDn.IsWithin(item.DistinguishedName, dn))) && Matches(item, filter))).ToList();
        return Task.FromResult(new AdminEntryPage([.. matches.Take(maxEntries).Select(item => ToEntry(item, attributes, int.MaxValue))], matches.Count > maxEntries));
    }

    public Task<AdminEntry?> ReadAsync(Guid id, IReadOnlyList<string> attributes, CancellationToken cancellationToken)
    {
        if (BeforeNextCleanupRead is { } meanwhile)
        {
            BeforeNextCleanupRead = null;
            meanwhile();
        }

        return Task.FromResult(_objects.FirstOrDefault(item => item.Id == id) is { } found ? ToEntry(found, attributes, int.MaxValue) : null);
    }

    public Task<AdminChangeOutcome> DisableAsync(Guid id, long expectedUserAccountControl, CancellationToken cancellationToken)
    {
        RunBeforeCleanupChange();
        CleanupCalls.Add($"disable {id:D}");
        if (_objects.FirstOrDefault(item => item.Id == id) is not { } found)
        {
            return Task.FromResult(AdminChangeOutcome.NotFound);
        }

        if (found.Text("userAccountControl") != expectedUserAccountControl.ToString(CultureInfo.InvariantCulture))
        {
            return Task.FromResult(AdminChangeOutcome.Conflict);
        }

        found.Values["userAccountControl"] = [(expectedUserAccountControl | 0x2).ToString(CultureInfo.InvariantCulture)];
        return Task.FromResult(AdminChangeOutcome.Done);
    }

    public Task<AdminChangeOutcome> MoveAsync(Guid id, string newRdn, string newParentDn, CancellationToken cancellationToken)
    {
        RunBeforeCleanupChange();
        CleanupCalls.Add($"move {id:D} to {newParentDn}");
        if (_objects.FirstOrDefault(item => item.Id == id) is not { } found)
        {
            return Task.FromResult(AdminChangeOutcome.NotFound);
        }

        found.DistinguishedName = $"{newRdn},{newParentDn}";
        return Task.FromResult(AdminChangeOutcome.Done);
    }

    private void RunBeforeCleanupChange()
    {
        if (BeforeNextCleanupChange is { } meanwhile)
        {
            BeforeNextCleanupChange = null;
            meanwhile();
        }
    }
}
