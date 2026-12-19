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
    /// other profiles, and the default one, are skipped for them. A group that wasn't found, in the matching profile or one
    /// checked before it, refuses recovery: matching without it could fall through to a later profile (or the default one)
    /// that asks for less.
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
            // Profiles that skip protected accounts can't apply to this one, missing group or not.
            var couldApply = !isProtected || profile is { AllowProtectedAccounts: true, IsExplicit: true };
            if (couldApply && MissingGroup(profile, groupSids) is { } missing)
            {
                return RecoveryMatch.Unknown($"the group '{missing}' in the recovery profile '{profile.Name}' wasn't found");
            }

            if (couldApply && Matches(profile, candidate, groupSids))
            {
                return new RecoveryMatch(profile, null);
            }
        }

        return isProtected
            ? RecoveryMatch.Refused("protected (administrative) account, and no recovery profile allows it")
            : new RecoveryMatch(policy.DefaultProfile, null);
    }

    /// <summary>
    /// Whether the account is in one of the profile's groups (if it lists any) and OUs (if it lists any). Like
    /// <see cref="IsInAllowedOus"/>, blank entries match nothing, so a list of only blank entries matches no one.
    /// </summary>
    public static bool Matches(RecoveryProfile profile, RecoveryAccount candidate, IReadOnlyDictionary<string, string?> groupSids)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(candidate);
        ArgumentNullException.ThrowIfNull(groupSids);
        var inGroup = profile.Groups.Count == 0 || (candidate.GroupSids is { } memberOf && profile.Groups.Any(group =>
            !string.IsNullOrWhiteSpace(group) && groupSids.TryGetValue(group.Trim(), out var sid) && sid is not null &&
            memberOf.Contains(sid, StringComparer.OrdinalIgnoreCase)));
        return inGroup && IsInAllowedOus(candidate.Account.DistinguishedName, profile.Ous);
    }
    /// <summary>The first group the profile names that wasn't found in the directory, or null.</summary>
    public static string? MissingGroup(RecoveryProfile profile, IReadOnlyDictionary<string, string?> groupSids)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(groupSids);
        return profile.Groups
            .Where(group => !string.IsNullOrWhiteSpace(group))
            .Select(group => group.Trim())
            .FirstOrDefault(group => !groupSids.TryGetValue(group, out var sid) || sid is null);
    }

    /// <summary>
    /// Every profile <see cref="Match"/> might pick for <paramref name="candidate"/> once what couldn't be read is known: the
    /// account's groups (null <see cref="RecoveryAccount.GroupSids"/>, so only adminCount and the groups' own SIDs can say
    /// it's protected) and the profiles' groups (missing ones, or all of them when <paramref name="groupSids"/> is null because
    /// the lookup failed). Profiles it surely doesn't match are left out; the list stops at the first one it surely gets, and
    /// ends with the default profile when it might be unprotected and no profile surely applies to it unprotected. Empty when the
    /// account can't use recovery whatever its groups are.
    /// </summary>
    public static IReadOnlyList<RecoveryProfile> PossibleProfiles(
        RecoveryAccount candidate, RecoveryPolicy policy, IReadOnlyDictionary<string, string?>? groupSids)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        ArgumentNullException.ThrowIfNull(policy);
        var dn = candidate.Account.DistinguishedName;
        if (!AccountPolicy.CanSignIn(candidate.Account) || !IsInAllowedOus(dn, policy.AllowedOus))
        {
            return [];
        }

        var maybeUnprotected = candidate.AdminCount == 0 && (candidate.GroupSids is null || !candidate.GroupSids.Any(IsProtectedGroup));
        var surelyUnprotected = maybeUnprotected && candidate.GroupSids is not null;
        // Set once a profile surely matches if the account is unprotected: later profiles only apply if it's protected.
        var unprotectedSettled = false;
        var possible = new List<RecoveryProfile>();
        foreach (var profile in policy.Profiles.Where(profile => profile is not null))
        {
            var allowsProtected = profile is { AllowProtectedAccounts: true, IsExplicit: true };
            if ((!maybeUnprotected || unprotectedSettled) && !allowsProtected)
            {
                continue;
            }

            var member = MightBeIn(profile, candidate, groupSids, allowsProtected);
            if (!IsInAllowedOus(dn, profile.Ous) || member == false)
            {
                continue;
            }

            possible.Add(profile);
            if (member == true)
            {
                if (surelyUnprotected || allowsProtected)
                {
                    return possible;
                }

                unprotectedSettled = true;
            }
        }

        if (maybeUnprotected && !unprotectedSettled)
        {
            possible.Add(policy.DefaultProfile);
        }

        return possible;
    }

    /// <summary>
    /// <see cref="Matches"/>'s group test with unknowns: true when the account is surely in one of the profile's groups (or it
    /// names none), false when surely in none, null when a group it might be in couldn't be read. For a profile that skips
    /// protected accounts, a protected group can't count: being in it would make the account protected.
    /// </summary>
    private static bool? MightBeIn(RecoveryProfile profile, RecoveryAccount candidate, IReadOnlyDictionary<string, string?>? groupSids, bool allowsProtected)
    {
        if (profile.Groups.Count == 0)
        {
            return true;
        }

        // Known to be in no group at all: no group-based profile can match, whatever its groups resolve to.
        if (candidate.GroupSids is { Count: 0 })
        {
            return false;
        }

        var unknown = false;
        foreach (var group in profile.Groups.Where(group => !string.IsNullOrWhiteSpace(group)).Select(group => group.Trim()))
        {
            if (groupSids is null || !groupSids.TryGetValue(group, out var sid) || sid is null)
            {
                unknown = true;
            }
            else if (!allowsProtected && IsProtectedGroup(sid))
            {
                continue;
            }
            else if (candidate.GroupSids is null)
            {
                unknown = true;
            }
            else if (candidate.GroupSids.Contains(sid, StringComparer.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return unknown ? null : false;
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

    /// <summary>
    /// True when <paramref name="distinguishedName"/> is inside one of <paramref name="allowedOus"/>, or the list is empty.
    /// Blank entries match nothing: a list of only blank entries is a mistake, and recovery resets passwords with the
    /// broker's rights, so it allows no one rather than everyone.
    /// </summary>
    public static bool IsInAllowedOus(string distinguishedName, IEnumerable<string> allowedOus)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        ArgumentNullException.ThrowIfNull(allowedOus);
        var entries = allowedOus.ToList();
        return entries.Count == 0 ||
            entries.Select(ou => ou?.Trim()).Any(ou => !string.IsNullOrEmpty(ou) && IsUnder(distinguishedName, ou));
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
