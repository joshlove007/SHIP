using Ship.Broker.Core;
using Ship.Broker.Core.Profile;
using Ship.Broker.Core.Questions;

namespace Ship.Tests.Broker;

// Security answers in a user attribute, and the group lookups recovery profiles need.
internal sealed partial class FakeDirectory : IQuestionsDirectory
{
    public const string HelpdeskGroup = "Helpdesk";
    public const string Helpdesk = "S-1-5-21-100-200-300-1300";

    /// <summary>Group names (sAMAccountName or DN) a recovery profile may name, and their SIDs.</summary>
    public Dictionary<string, string> GroupSids { get; } = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Domain Admins"] = DomainAdmins,
        ["CN=Domain Admins,CN=Users,DC=example,DC=test"] = DomainAdmins,
        ["Domain Users"] = DomainUsers,
        [HelpdeskGroup] = Helpdesk,
        ["Domain Computers"] = "S-1-5-21-100-200-300-515",
        ["Users"] = "S-1-5-32-545",
    };

    public int GroupLookups { get; private set; }

    /// <summary>When set, group lookups for recovery profiles fail the way an LDAP error would.</summary>
    public bool FailGroupLookups { get; set; }

    /// <summary>How many of the next group lookups fail the way an LDAP error would; later ones work again.</summary>
    public int FailNextGroupLookups { get; set; }

    /// <summary>When set, reading the answers attribute fails the way an LDAP error would.</summary>
    public bool FailResponseReads { get; set; }

    /// <summary>The stored value of the answers attribute per SID.</summary>
    public Dictionary<string, string> Responses { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Accounts AD lets write their own answers attribute (others need the broker's rights).</summary>
    public HashSet<string> MayWriteOwnResponses { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>When false, AD refuses admins writing other users' answers too.</summary>
    public bool AdminsMayWriteResponses { get; set; } = true;

    /// <summary>Every write: "target attribute by actor as User|Broker".</summary>
    public List<string> ResponseWrites { get; } = [];

    public string? LastResponsesAttribute { get; private set; }

    public DirectoryAccount Named(string sam) => _accounts.Single(account => account.SamAccountName == sam);

    public Task<string?> FindGroupSidAsync(string group, CancellationToken cancellationToken)
    {
        GroupLookups++;
        if (FailGroupLookups || (FailNextGroupLookups > 0 && FailNextGroupLookups-- > 0))
        {
            throw new InvalidOperationException("The group lookup failed.");
        }

        return Task.FromResult(GroupSids.TryGetValue(group, out var sid) ? sid : null);
    }

    public Task<IReadOnlyList<string>> ReadResponsesAsync(DirectoryAccount account, string attribute, CancellationToken cancellationToken)
    {
        LastResponsesAttribute = attribute;
        if (FailResponseReads)
        {
            throw new InvalidOperationException("The attribute read failed.");
        }

        return Task.FromResult<IReadOnlyList<string>>(Responses.TryGetValue(account.Sid, out var value) ? [value] : []);
    }

    public Task<DirectoryWriteOutcome> WriteResponsesAsync(
        DirectoryAccount account, string attribute, string? value, DirectoryAccount actingAs, WriteAs writeAs, CancellationToken cancellationToken)
    {
        LastResponsesAttribute = attribute;
        ResponseWrites.Add($"{account.SamAccountName} {attribute} by {actingAs.SamAccountName} as {writeAs}");
        var own = account.Sid == actingAs.Sid;
        var allowed = writeAs == WriteAs.Broker
            ? own
            : own ? MayWriteOwnResponses.Contains(account.Sid) : AdminsMayWriteResponses && GroupMembers[AdminGroup].Contains(actingAs.Sid);
        if (!allowed)
        {
            return Task.FromResult(DirectoryWriteOutcome.InsufficientRights);
        }

        if (value is null)
        {
            Responses.Remove(account.Sid);
        }
        else
        {
            Responses[account.Sid] = value;
        }

        return Task.FromResult(DirectoryWriteOutcome.Written);
    }
}
