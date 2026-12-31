using System.Text;

namespace Ship.Broker.Core;

/// <summary>
/// The read-only bind accounts SHIP's "Connect an app" page makes for LDAP apps. They exist for an app to look people up, never
/// for a person to sign in with, so every SHIP sign-in path refuses them (<see cref="AccountPolicy.CanSignIn"/>). An account is
/// one when it is in the <c>SHIP Apps</c> OU at the top of the domain, or a member of the <c>SHIP App Readers</c> group in it.
/// Both are checked because an admin may have moved the account, or added another one to the group by hand.
/// </summary>
public static class AppAccounts
{
    /// <summary>The OU the accounts and their group live in, at the top of the domain.</summary>
    public const string OuName = "SHIP Apps";

    /// <summary>The group every one of the accounts is a member of.</summary>
    public const string GroupName = "SHIP App Readers";

    /// <summary>Whether <paramref name="account"/> is one of the accounts, by where it is and by the groups the directory reported.</summary>
    public static bool Is(DirectoryAccount account)
    {
        ArgumentNullException.ThrowIfNull(account);
        return account.IsAppAccount || IsInAppOu(account.DistinguishedName);
    }

    /// <summary>Whether a distinguished name is the <c>SHIP Apps</c> OU at the top of a domain, or anything below it.</summary>
    public static bool IsInAppOu(string? distinguishedName)
    {
        var parts = Split(distinguishedName);
        for (var i = 0; i < parts.Count; i++)
        {
            // OU=SHIP Apps followed only by the domain's own DC= parts.
            if (string.Equals(parts[i], $"OU={OuName}", StringComparison.OrdinalIgnoreCase) &&
                parts.Skip(i + 1).All(part => part.StartsWith("DC=", StringComparison.OrdinalIgnoreCase)) && parts.Count > i + 1)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Whether one of the groups an account is a member of (distinguished names, as <c>memberOf</c> gives them) is the readers group.</summary>
    public static bool IsMemberOfReaders(IEnumerable<string> memberOf)
    {
        ArgumentNullException.ThrowIfNull(memberOf);
        return memberOf.Any(group =>
        {
            var parts = Split(group);
            return parts.Count > 2 &&
                   string.Equals(parts[0], $"CN={GroupName}", StringComparison.OrdinalIgnoreCase) &&
                   IsInAppOu(string.Join(',', parts.Skip(1)));
        });
    }

    // The parts of a DN, split at commas that aren't escaped, with spaces around each trimmed.
    private static List<string> Split(string? distinguishedName)
    {
        var parts = new List<string>();
        var current = new StringBuilder();
        var escaped = false;
        foreach (var c in distinguishedName ?? string.Empty)
        {
            if (escaped)
            {
                current.Append(c);
                escaped = false;
            }
            else if (c == '\\')
            {
                current.Append(c);
                escaped = true;
            }
            else if (c == ',')
            {
                parts.Add(current.ToString().Trim());
                current.Clear();
            }
            else
            {
                current.Append(c);
            }
        }

        parts.Add(current.ToString().Trim());
        return parts;
    }
}
