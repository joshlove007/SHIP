using System.Globalization;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Queries;
using Ship.Channel;
using Ship.Core.Directory;

namespace Ship.Broker.Core.Hygiene;

/// <summary>A group whose members are never stale, as the directory named it.</summary>
public sealed record ExcludedGroup(string DistinguishedName, string Sid)
{
    /// <summary>The groups nested in it: their primary-group members are its members too.</summary>
    public IReadOnlyList<string> NestedSids { get; init; } = [];

    /// <summary>Its own SID and its nested groups'.</summary>
    public IEnumerable<string> AllSids => NestedSids.Prepend(Sid);
}

/// <summary>What <see cref="StaleRules.Classify"/> made of one object.</summary>
public enum StaleVerdict
{
    /// <summary>Not stale, or not something the rules look at.</summary>
    NotStale,

    /// <summary>Stale, but the policy's exclusions keep it out.</summary>
    Excluded,
    Stale,
}

/// <summary>A stale account, as one search read it.</summary>
/// <param name="LastSignIn">The newest sign-in known (lastLogonTimestamp, or lastLogon from every DC when <paramref name="Exact"/>).</param>
/// <param name="Exact">The last sign-in is every domain controller's newest lastLogon, not the replicated approximation.</param>
public sealed record StaleCandidate(
    AdminObjectSummary Item,
    string Sid,
    AdminEntry Entry,
    IReadOnlyList<AdminStaleReason> Reasons,
    DateTimeOffset? LastSignIn,
    bool Exact,
    DateTimeOffset? Created,
    DateTimeOffset? Expires)
{
    public AdminStaleAccount ToAccount() => new(Item, Reasons, LastSignIn, Exact ? AdminSignInSource.AllDomainControllers : AdminSignInSource.Approximate, Created, Expires);
}

/// <summary>
/// What makes a user or computer stale, as one set of thresholds at one moment: the LDAP filter that finds the candidates
/// (built and escaped here), and the check of each one the directory returned, which decides on its own and leaves out
/// anything it can't read for sure. Domain controllers, critical objects, built-in accounts and accounts whose flags can't
/// be read are never stale; neither is anything an exclusion names (counted apart). An account that never signed in only
/// counts once it's older than the grace period, so a new account isn't caught before its first sign-in.
/// </summary>
public sealed record StaleRules(
    DateTimeOffset Now,
    int InactiveDays,
    int NeverSignedInDays,
    bool IncludeExpired,
    bool IncludeDisabled,
    bool Users,
    bool Computers,
    IReadOnlyList<string> ExcludedOus,
    IReadOnlyList<ExcludedGroup> ExcludedGroups)
{
    private const long AccountDisabled = 0x2;
    private const long ServerTrustAccount = 0x2000;
    private const long PartialSecretsAccount = 0x4000000;

    // The built-in Administrator, Guest and krbtgt.
    private static readonly string[] BuiltInRids = ["500", "501", "502"];

    /// <summary>Everything the filter and <see cref="Classify"/> read.</summary>
    public static IReadOnlyList<string> Attributes { get; } =
        [.. AdminObjects.SummaryAttributes, "lastLogonTimestamp", "lastLogon", "whenCreated", "accountExpires", "primaryGroupID", "memberOf"];

    /// <summary>Attributes the rules can't do without; when the policy hides one, nothing can be listed.</summary>
    public static IReadOnlyList<string> Needed { get; } = ["userAccountControl", "lastLogonTimestamp", "whenCreated", "accountExpires"];

    public DateTimeOffset InactiveCutoff => Now.AddDays(-InactiveDays);

    public DateTimeOffset CreatedCutoff => Now.AddDays(-NeverSignedInDays);

    /// <summary>The candidates: enabled (unless disabled ones are wanted) users and computers that match a rule, minus excluded groups' members.</summary>
    public string Filter()
    {
        var kinds = new List<string>();
        if (Users)
        {
            kinds.Add(AdminDirectoryText.AllUsersFilter);
        }

        if (Computers)
        {
            kinds.Add($"(&(objectCategory=computer){Not(ServerTrustAccount)}{Not(PartialSecretsAccount)})");
        }

        var inactive = QueryText.FileTime(InactiveCutoff);
        var created = QueryText.GeneralizedTime(CreatedCutoff);
        var rules = $"(lastLogonTimestamp<={inactive})(&(!(lastLogonTimestamp=*))(whenCreated<={created}))";
        if (IncludeExpired && Users)
        {
            // 0 and the largest value mean "never"; anything at or before now has passed.
            rules += $"(&(objectCategory=person)(accountExpires>=1)(accountExpires<={QueryText.FileTime(Now)}))";
        }

        var exclusions = string.Concat(ExcludedGroups.Select(group =>
            $"(!(memberOf:{QueryText.InChain}:={LdapFilter.Escape(group.DistinguishedName)}))" +
            string.Concat(group.AllSids.Select(Rid).OfType<string>().Distinct(StringComparer.Ordinal).Select(rid => $"(!(primaryGroupID={rid}))"))));
        var enabled = IncludeDisabled ? string.Empty : Not(AccountDisabled);
        return $"(&(|{string.Concat(kinds)}){enabled}(!(isCriticalSystemObject=TRUE))(|{rules}){exclusions})";
    }

    /// <summary>
    /// Whether one entry is stale under these rules, on its own: the filter only narrows the search. <paramref name="exact"/>
    /// is the newest lastLogon of every domain controller, when they were all asked.
    /// </summary>
    public (StaleVerdict Verdict, StaleCandidate? Candidate) Classify(AdminEntry entry, DateTimeOffset? exact = null, bool exactKnown = false)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (AdminObjects.ToSummary(entry) is not { } summary || summary.Kind is not (AdminObjectKind.User or AdminObjectKind.Computer) ||
            (summary.Kind == AdminObjectKind.User && !Users) || (summary.Kind == AdminObjectKind.Computer && !Computers))
        {
            return (StaleVerdict.NotStale, null);
        }

        // Flags that can't be read could hide a domain controller, or an account in any state: never stale.
        if (entry.Number("userAccountControl") is not { } flags || (flags & (ServerTrustAccount | PartialSecretsAccount)) != 0 ||
            (!IncludeDisabled && (flags & AccountDisabled) != 0))
        {
            return (StaleVerdict.NotStale, null);
        }

        var sid = AdminObjectText.SidText(entry.Bytes("objectSid"));
        if (sid is null || summary.SamAccountName is null ||
            AdminObjectText.IsCriticalObject(summary.Kind, AdminObjectText.ParseLink(entry.DistinguishedName).DistinguishedName, sid, summary.SamAccountName, flags, AccountAttributeText.IsCriticalSystemObject(entry.Text("isCriticalSystemObject"))) ||
            AccountAttributeText.IsCriticalSystemObject(entry.Text("isCriticalSystemObject")) ||
            BuiltInRids.Contains(Rid(sid), StringComparer.Ordinal))
        {
            return (StaleVerdict.NotStale, null);
        }

        var replicated = AdminObjectText.FileTime(entry.Number("lastLogonTimestamp"));
        var lastSignIn = exactKnown ? Later(replicated, exact) : replicated;
        var created = AdminObjectText.GeneralizedTime(entry.Text("whenCreated"));
        var reasons = new List<AdminStaleReason>();
        if (lastSignIn is { } signedIn)
        {
            if (signedIn <= InactiveCutoff)
            {
                reasons.Add(AdminStaleReason.Inactive);
            }
        }
        else if (created is { } made && made <= CreatedCutoff && (!entry.Has("lastLogonTimestamp") || entry.Number("lastLogonTimestamp") == 0))
        {
            // 0 means "never" as much as no value does; a lastLogonTimestamp that's there but can't be read (or is negative) isn't "never".
            reasons.Add(AdminStaleReason.NeverSignedIn);
        }

        DateTimeOffset? expired = null;
        if (IncludeExpired && summary.Kind == AdminObjectKind.User &&
            AccountAttributeText.TryAccountExpires(entry.Text("accountExpires"), out var expires) && expires is { } when && when <= Now)
        {
            expired = when;
            reasons.Add(AdminStaleReason.Expired);
        }

        if (reasons.Count == 0)
        {
            return (StaleVerdict.NotStale, null);
        }

        var candidate = new StaleCandidate(summary, sid, entry, reasons, lastSignIn, exactKnown, created, expired);
        return (IsExcluded(entry, sid) ? StaleVerdict.Excluded : StaleVerdict.Stale, candidate);
    }

    /// <summary>Whether the exclusions keep this object out: in an excluded OU, or (as far as read here) in an excluded group.</summary>
    public bool IsExcluded(AdminEntry entry, string? sid)
    {
        ArgumentNullException.ThrowIfNull(entry);
        var dn = AdminObjectText.ParseLink(entry.DistinguishedName).DistinguishedName;
        // Compared the way LDAP does, so OU=Break\2Cglass in the policy is the directory's OU=Break\,glass.
        if (ExcludedOus.Any(ou => LdapDn.IsWithin(dn, ou)))
        {
            return true;
        }

        // The filter already leaves out nested members; this catches the primary group and direct membership it read.
        var primary = entry.Number("primaryGroupID")?.ToString(CultureInfo.InvariantCulture);
        var memberOf = entry.Texts("memberOf").Select(value => AdminObjectText.ParseLink(value).DistinguishedName).ToList();
        return ExcludedGroups.Any(group =>
            (primary is not null && sid is not null && group.AllSids.Any(groupSid => SameDomain(groupSid, sid) && Rid(groupSid) == primary)) ||
            memberOf.Any(dn => AdminDirectoryText.SameDn(dn, group.DistinguishedName)));
    }

    /// <summary>The rules in words, for reports and the event log.</summary>
    public string Describe() =>
        $"no sign-in for {InactiveDays} days, or never signed in and created at least {NeverSignedInDays} days ago" +
        (IncludeExpired && Users ? ", or expired" : string.Empty) +
        $"; {(Users && Computers ? "users and computers" : Users ? "users" : "computers")}" +
        (IncludeDisabled ? ", disabled ones included" : string.Empty) +
        (ExcludedGroups.Count + ExcludedOus.Count) switch { 0 => string.Empty, 1 => "; 1 exclusion", var count => $"; {count} exclusions" };

    private static string Not(long flag) => $"(!{QueryText.Flag(flag)})";

    private static string? Rid(string? sid) => sid?.LastIndexOf('-') is { } dash and > 0 ? sid[(dash + 1)..] : null;

    private static bool SameDomain(string one, string other) =>
        one.LastIndexOf('-') is var a and > 0 && other.LastIndexOf('-') is var b and > 0 && string.Equals(one[..a], other[..b], StringComparison.OrdinalIgnoreCase);

    private static DateTimeOffset? Later(DateTimeOffset? one, DateTimeOffset? other) =>
        one is null ? other : other is null ? one : one > other ? one : other;
}
