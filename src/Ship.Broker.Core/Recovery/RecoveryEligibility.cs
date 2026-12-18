namespace Ship.Broker.Core.Recovery;

/// <summary>Which accounts the anonymous recovery flow may touch.</summary>
public static class RecoveryEligibility
{
    // Groups whose members AD protects through AdminSDHolder, plus Group Policy Creator Owners: resetting any of these
    // through an anonymous flow would be a way into the whole domain.
    private static readonly HashSet<string> ProtectedBuiltinGroups = new(StringComparer.OrdinalIgnoreCase)
    {
        "S-1-5-32-544", // Administrators
        "S-1-5-32-548", // Account Operators
        "S-1-5-32-549", // Server Operators
        "S-1-5-32-550", // Print Operators
        "S-1-5-32-551", // Backup Operators
        "S-1-5-32-552", // Replicator
    };

    private static readonly HashSet<string> ProtectedDomainRids =
    [
        "512", // Domain Admins
        "516", // Domain Controllers
        "518", // Schema Admins
        "519", // Enterprise Admins
        "520", // Group Policy Creator Owners
        "521", // Read-only Domain Controllers
        "526", // Key Admins
        "527", // Enterprise Key Admins
    ];

    /// <summary>
    /// The recovery profile that applies to <paramref name="candidate"/>, or why none does (for the event log, never for the
    /// user). Built-in and disabled accounts and accounts outside <see cref="RecoveryPolicy.AllowedOus"/> never qualify.
    /// Protected accounts only qualify through a profile that names them (by group or OU) and allows protected accounts;
    /// other profiles, and the default one, are skipped for them.
    /// </summary>
    /// <param name="groupSids">The SID of each group the profiles name, as configured; null for groups that weren't found.</param>
    public static RecoveryMatch Match(RecoveryAccount? candidate, RecoveryPolicy policy, IReadOnlyDictionary<string, string?> groupSids)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(groupSids);
        if (candidate is null)
        {
            return RecoveryMatch.Refused("no such user");
        }

        if (!AccountPolicy.CanSignIn(candidate.Account))
        {
            return RecoveryMatch.Refused("account may not use SHIP");
        }

        if (!IsInAllowedOus(candidate.Account.DistinguishedName, policy.AllowedOus))
        {
            return RecoveryMatch.Refused("outside the allowed OUs");
        }

        var isProtected = IsProtected(candidate);
        foreach (var profile in policy.Profiles.Where(profile => profile is not null))
        {
            if (Matches(profile, candidate, groupSids) && (!isProtected || profile is { AllowProtectedAccounts: true, IsExplicit: true }))
            {
                return new RecoveryMatch(profile, null);
            }
        }

        return isProtected
            ? RecoveryMatch.Refused("protected (administrative) account, and no recovery profile allows it")
            : new RecoveryMatch(policy.DefaultProfile, null);
    }

    /// <summary>Whether the account is in one of the profile's groups (if it names any) and OUs (if it names any).</summary>
    public static bool Matches(RecoveryProfile profile, RecoveryAccount candidate, IReadOnlyDictionary<string, string?> groupSids)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(candidate);
        ArgumentNullException.ThrowIfNull(groupSids);
        var groups = profile.Groups.Where(group => !string.IsNullOrWhiteSpace(group)).Select(group => group.Trim()).ToList();
        var ous = profile.Ous.Where(ou => !string.IsNullOrWhiteSpace(ou)).ToList();
        var inGroup = groups.Count == 0 || (candidate.GroupSids is { } memberOf && groups.Any(group =>
            groupSids.TryGetValue(group, out var sid) && sid is not null && memberOf.Contains(sid, StringComparer.OrdinalIgnoreCase)));
        return inGroup && (ous.Count == 0 || IsInAllowedOus(candidate.Account.DistinguishedName, ous));
    }
    public static bool IsProtected(RecoveryAccount candidate)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        return candidate.AdminCount != 0 || candidate.GroupSids is null || candidate.GroupSids.Any(IsProtectedGroup);
    }

    internal static bool IsProtectedGroup(string sid)
    {
        if (ProtectedBuiltinGroups.Contains(sid))
        {
            return true;
        }

        return sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) && ProtectedDomainRids.Contains(sid[(sid.LastIndexOf('-') + 1)..]);
    }

    /// <summary>True when <paramref name="distinguishedName"/> is inside one of <paramref name="allowedOus"/>, or the list is empty.</summary>
    public static bool IsInAllowedOus(string distinguishedName, IEnumerable<string> allowedOus)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        ArgumentNullException.ThrowIfNull(allowedOus);
        var configured = allowedOus.Select(ou => ou?.Trim()).Where(ou => !string.IsNullOrEmpty(ou)).ToList();
        return configured.Count == 0 || configured.Any(ou => IsUnder(distinguishedName, ou!));
    }

    private static bool IsUnder(string distinguishedName, string container)
    {
        var suffix = "," + container;
        if (!distinguishedName.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        // The comma has to be a real separator, not an escaped "\," inside a name like "CN=a\,OU=Staff".
        var comma = distinguishedName.Length - suffix.Length;
        var backslashes = 0;
        for (var i = comma - 1; i >= 0 && distinguishedName[i] == '\\'; i--)
        {
            backslashes++;
        }

        return backslashes % 2 == 0;
    }
}
