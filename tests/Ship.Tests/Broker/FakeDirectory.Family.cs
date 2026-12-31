using System.Globalization;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Family;

namespace Ship.Tests.Broker;

// Family accounts: kids are read with the broker's rights through the cleanup searches (SearchAsync and ReadAsync in
// FakeDirectory.Hygiene.cs serve both), and bedtime's disabled flag is swapped exactly, so a value changed meanwhile is a conflict.
internal sealed partial class FakeDirectory : IFamilyDirectory
{
    public const string KidsOu = "OU=Kids," + DomainDn;

    /// <summary>
    /// Adds a kid: an object the broker reads, an account that can sign in, recovery details (adminCount and groups) and an
    /// admin console user (for password resets), all with one objectGUID. <paramref name="parentDn"/> goes in manager.
    /// </summary>
    public (Guid Id, DirectoryAccount Account) AddKid(int number, string name, string sam, string? parentDn, string container = KidsOu, int adminCount = 0, IReadOnlyList<string>? groups = null)
    {
        var id = ObjectId(60_000 + number);
        var rid = $"-{61_000 + number}";
        var dn = $"CN={name},{container}";
        var item = UserObject(id, dn, name, sam, rid, isProtected: adminCount != 0);
        if (parentDn is not null)
        {
            item.Values["manager"] = [parentDn];
        }

        _objects.Add(item);
        var account = new DirectoryAccount(DomainSid + rid, sam, $"{sam}@example.test", name, dn, true, id);
        Replace(account);
        Recovery[account.Sid] = (null, adminCount, groups ?? [DomainUsers]);
        GroupSids[AdminGroup] = AdminGroupSid;
        var details = User(60_000 + number, rid, name, sam, isProtected: adminCount != 0);
        _adminUsers.Add(details with { DistinguishedName = dn });
        return (id, account);
    }

    /// <summary>Names <paramref name="parentDn"/> in a kid's secretary, the other way to link a parent.</summary>
    public void SetSecretary(Guid kid, string parentDn) => Object(kid).Values["secretary"] = [parentDn];

    /// <summary>
    /// Searches with several bases search each in turn, like the broker does, so an object inside two of them is found twice.
    /// </summary>
    public bool SearchesEachBase { get; set; }

    /// <summary>False acts like direct LDAP mode.</summary>
    public bool FamilyAvailable { get; set; } = true;

    /// <summary>Every change bedtime made with the broker's rights: "disable {id}" or "enable {id}".</summary>
    public List<string> BedtimeCalls { get; } = [];

    public Task<AdminChangeOutcome> SetDisabledAsync(Guid id, long expectedUserAccountControl, bool disabled, CancellationToken cancellationToken)
    {
        BedtimeCalls.Add($"{(disabled ? "disable" : "enable")} {id:D}");
        if (_objects.FirstOrDefault(item => item.Id == id) is not { } found)
        {
            return Task.FromResult(AdminChangeOutcome.NotFound);
        }

        if (found.Text("userAccountControl") != expectedUserAccountControl.ToString(CultureInfo.InvariantCulture))
        {
            return Task.FromResult(AdminChangeOutcome.Conflict);
        }

        var flags = disabled ? expectedUserAccountControl | 0x2 : expectedUserAccountControl & ~0x2L;
        found.Values["userAccountControl"] = [flags.ToString(CultureInfo.InvariantCulture)];
        return Task.FromResult(AdminChangeOutcome.Done);
    }
}
