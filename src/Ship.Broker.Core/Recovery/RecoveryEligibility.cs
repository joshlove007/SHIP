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

    /// <summary>Null when the account may use recovery, otherwise the reason (for the event log, never for the user).</summary>
    public static string? Refusal(RecoveryAccount? candidate, RecoveryPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        if (candidate is null)
        {
            return "no such user";
        }

        if (!AccountPolicy.CanSignIn(candidate.Account))
        {
            return "account may not use SHIP";
        }

        if (IsProtected(candidate))
        {
            return "protected (administrative) account";
        }

        if (!IsInAllowedOus(candidate.Account.DistinguishedName, policy.AllowedOus))
        {
            return "outside the allowed OUs";
        }

        return string.IsNullOrWhiteSpace(candidate.RecoveryEmail) ? "no recovery email on file" : null;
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
