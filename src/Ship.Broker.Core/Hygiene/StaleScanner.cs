using Ship.Broker.Core.Admin;
using Ship.Broker.Core.DirectoryText;
using Ship.Channel;

namespace Ship.Broker.Core.Hygiene;

/// <summary>What one look for stale accounts found.</summary>
/// <param name="Stale">The stale accounts, the longest unused first.</param>
/// <param name="Excluded">Stale accounts the exclusions kept out.</param>
/// <param name="SignedInSince">Accounts the replicated sign-in time called stale that, asked the other DCs, signed in since (on any that answered).</param>
/// <param name="Truncated">More objects matched than were looked at.</param>
/// <param name="Unreadable">Matches without a readable objectGUID, left out.</param>
public sealed record StaleScan(IReadOnlyList<StaleCandidate> Stale, int Excluded, int SignedInSince, bool Truncated, int Unreadable, string? ExactNote);

/// <summary>
/// Finding stale accounts with a search the caller runs (as the admin for the console, with the broker's rights for a
/// scheduled run): resolves the excluded groups, searches with <see cref="StaleRules.Filter"/>, checks each entry with
/// <see cref="StaleRules.Classify"/>, and asks every domain controller where that's cheap. Counts are made after checking.
/// </summary>
public static class StaleScanner
{
    /// <summary>The most groups nested in one excluded group that are read for their primary-group members.</summary>
    public const int MaxNestedGroups = 500;

    /// <summary>
    /// The excluded groups as the directory names them, with every group nested in each (whose primary-group members belong
    /// to it too, which memberOf doesn't show), or the first one that can't be found, is ambiguous or has more nested groups
    /// than SHIP reads: then nothing may be listed, since its members can't be told apart.
    /// </summary>
    /// <param name="search">Runs a filter over the domain and returns at most the given number of entries (and whether there were more).</param>
    public static async Task<(IReadOnlyList<ExcludedGroup>? Groups, string? Missing)> ResolveGroupsAsync(
        IReadOnlyList<string> names, Func<string, int, Task<AdminEntryPage>> search)
    {
        ArgumentNullException.ThrowIfNull(names);
        ArgumentNullException.ThrowIfNull(search);
        var groups = new List<ExcludedGroup>();
        foreach (var name in names)
        {
            var value = LdapFilter.Escape(name);
            var found = await search($"(&(objectCategory=group)(|(sAMAccountName={value})(distinguishedName={value})))", 2);
            var matches = found.Entries
                .Where(entry => AdminPolicy.Names(name, entry.Text("sAMAccountName"), AdminObjectText.ParseLink(entry.DistinguishedName).DistinguishedName))
                .Select(entry => (DistinguishedName: AdminObjectText.ParseLink(entry.DistinguishedName).DistinguishedName, Sid: AdminObjectText.SidText(entry.Bytes("objectSid"))))
                .ToList();
            if (matches is not [{ Sid: { } sid } only])
            {
                return (null, name);
            }

            var nested = await search($"(&(objectCategory=group)(memberOf:{Queries.QueryText.InChain}:={LdapFilter.Escape(only.DistinguishedName)}))", MaxNestedGroups);
            // A nested group whose SID can't be read can't be excluded as a primary group: then nothing may be listed.
            var nestedSids = nested.Entries.Select(entry => AdminObjectText.SidText(entry.Bytes("objectSid"))).ToList();
            if (nested.More || nestedSids.Any(nestedSid => nestedSid is null))
            {
                return (null, name);
            }

            groups.Add(new ExcludedGroup(only.DistinguishedName, sid)
            {
                NestedSids = [.. nestedSids.OfType<string>()],
            });
        }

        return (groups, null);
    }

    /// <param name="search">Runs a filter over the domain (or the OUs a scheduled run looks in) and returns what it read.</param>
    /// <param name="exactFor">Which stale candidates to ask every DC about (all of them, or only those a run would change).</param>
    public static async Task<StaleScan> ScanAsync(
        StaleRules rules,
        Func<string, Task<AdminEntryPage>> search,
        ExactSignIns exact,
        bool lastLogonRead,
        int exactBudget,
        Func<IReadOnlyList<StaleCandidate>, IReadOnlyList<StaleCandidate>>? exactFor,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(search);
        ArgumentNullException.ThrowIfNull(exact);
        var found = await search(rules.Filter());
        var unreadable = 0;
        var excluded = 0;
        var stale = new List<StaleCandidate>();
        var seen = new HashSet<Guid>();
        foreach (var entry in found.Entries)
        {
            if (AdminObjects.Id(entry) is not { } id)
            {
                unreadable++;
                continue;
            }

            if (!seen.Add(id))
            {
                continue;
            }

            var (verdict, candidate) = rules.Classify(entry);
            if (verdict == StaleVerdict.Excluded)
            {
                excluded++;
            }
            else if (verdict == StaleVerdict.Stale)
            {
                stale.Add(candidate!);
            }
        }

        // Only a sign-in can make an account less stale, so only those listed for no sign-in are worth asking about.
        var signInBased = stale.Where(candidate => candidate.Reasons.Any(reason => reason != AdminStaleReason.Expired)).ToList();
        var ask = exactFor is null ? signInBased : exactFor(Ordered(signInBased));
        var exactResult = await exact.ReadAsync(ask, lastLogonRead, exactBudget, cancellationToken);
        var signedInSince = 0;
        var ruledOutByPartial = 0;
        var result = new List<StaleCandidate>();
        foreach (var candidate in stale)
        {
            if (exactResult.LastSignIns.TryGetValue(candidate.Item.Id, out var newest))
            {
                var (verdict, refined) = rules.Classify(candidate.Entry, newest, exactKnown: true);
                if (verdict == StaleVerdict.Stale)
                {
                    result.Add(refined!);
                }
                else
                {
                    signedInSince++;
                }
            }
            else if (exactResult.Partial.TryGetValue(candidate.Item.Id, out var partial))
            {
                // Some DC didn't answer: a recent sign-in on one that did still rules the account out, but what's left stays
                // approximate, since the one that didn't answer may know a later sign-in.
                var (verdict, refined) = rules.Classify(candidate.Entry, partial, exactKnown: true);
                if (verdict == StaleVerdict.Stale)
                {
                    result.Add(refined! with { Exact = false });
                }
                else
                {
                    signedInSince++;
                    ruledOutByPartial++;
                }
            }
            else
            {
                result.Add(candidate);
            }
        }

        var note = exactResult.Note;
        if (ruledOutByPartial > 0 && exactResult.Unanswered > 0)
        {
            var left = exactResult.Unanswered - ruledOutByPartial;
            note = left > 0 ? ExactSignIns.UnansweredNote(left) : null;
        }

        return new StaleScan(Ordered(result), excluded, signedInSince, found.More, unreadable, note);
    }

    /// <summary>Never signed in first, then the longest unused, then by name.</summary>
    public static IReadOnlyList<StaleCandidate> Ordered(IEnumerable<StaleCandidate> candidates) =>
        [.. candidates
            .OrderBy(candidate => candidate.LastSignIn ?? DateTimeOffset.MinValue)
            .ThenBy(candidate => candidate.Item.Name, StringComparer.CurrentCultureIgnoreCase)
            .ThenBy(candidate => candidate.Item.Id)];
}
