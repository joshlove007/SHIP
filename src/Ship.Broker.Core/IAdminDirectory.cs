using System.Text.RegularExpressions;
using Ship.Channel;

namespace Ship.Broker.Core;

/// <summary>Broker policy section "Admin": who may use the directory admin console and how careful it is.</summary>
public sealed class AdminPolicy
{
    public const string SectionName = "Admin";

    /// <summary>
    /// The AD group (sAMAccountName or distinguished name) whose members, directly or through nested groups, may use the
    /// console. Empty switches the console off.
    /// </summary>
    public string? Group { get; set; }

    /// <summary>
    /// Password resets, and any action on a protected account (adminCount=1), need a session that signed in at most this
    /// long ago. Older sessions are sent back through sign-in first.
    /// </summary>
    public TimeSpan ProtectedActionMaxSignInAge { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>Whether admins may act on protected accounts (adminCount=1) at all. AD's own permissions still apply.</summary>
    public bool AllowProtectedAccounts { get; set; } = true;

    public bool ConsoleEnabled => !string.IsNullOrWhiteSpace(Group);
}

/// <summary>What happened when the directory was asked to change a user.</summary>
public enum AdminChangeOutcome
{
    Done,
    NotFound,
    /// <summary>Active Directory refused: the admin lacks the permission.</summary>
    AccessDenied,
    /// <summary>The new password breaks the domain's length or complexity rules.</summary>
    PasswordRejected,
    /// <summary>The password was reset but the follow-up (must change, unlock) failed.</summary>
    PartiallyApplied,
    Failed,
}

/// <summary>
/// A user named by its objectGUID or SID, the only ways the portal may name a target. Distinguished names from the portal
/// are never accepted, so it can't point the broker at an object it didn't get from an earlier result.
/// </summary>
public sealed partial record AdminTarget
{
    private AdminTarget(Guid? objectGuid, string? sid)
    {
        ObjectGuid = objectGuid;
        Sid = sid;
    }

    public Guid? ObjectGuid { get; }

    public string? Sid { get; }

    public static AdminTarget FromGuid(Guid objectGuid) => new(objectGuid, null);

    public static AdminTarget? Parse(string? value)
    {
        value = value?.Trim();
        if (string.IsNullOrEmpty(value) || value.Length > 80)
        {
            return null;
        }

        if (Guid.TryParseExact(value, "D", out var guid) && guid != Guid.Empty)
        {
            return new AdminTarget(guid, null);
        }

        // Users always have a domain SID: S-1-5-21-<three domain parts>-<RID>.
        return DomainSid().IsMatch(value) ? new AdminTarget(null, value.ToUpperInvariant()) : null;
    }

    public override string ToString() => ObjectGuid?.ToString("D") ?? Sid!;

    [GeneratedRegex(@"\A[sS]-1-5-21(-[0-9]{1,10}){4}\z", RegexOptions.CultureInvariant)]
    private static partial Regex DomainSid();
}

/// <summary>A user search as the directory runs it. <see cref="LdapFilter"/> is built (and escaped) by the broker, never by the portal.</summary>
public sealed record AdminUserSearch(string Text, string LdapFilter, int Page, int PageSize);

/// <summary>The directory side of the admin console. Everything except the group check runs as the admin (S4U).</summary>
public interface IAdminDirectory
{
    /// <summary>
    /// Whether <paramref name="account"/> is a member of <paramref name="group"/> (sAMAccountName or DN), including through
    /// nested groups.
    /// </summary>
    Task<bool> IsMemberOfGroupAsync(DirectoryAccount account, string group, CancellationToken cancellationToken);

    Task<AdminUserSearchResult> SearchUsersAsync(DirectoryAccount admin, AdminUserSearch search, CancellationToken cancellationToken);

    /// <summary>The user's details as <paramref name="admin"/> can read them, or null when there's no such user (or it's hidden).</summary>
    Task<AdminUserDetails?> GetUserAsync(DirectoryAccount admin, AdminTarget target, CancellationToken cancellationToken);

    Task<AdminChangeOutcome> ResetPasswordAsync(
        DirectoryAccount admin, Guid user, string newPassword, bool mustChangeAtNextSignIn, bool unlock, CancellationToken cancellationToken);

    Task<AdminChangeOutcome> UnlockAsync(DirectoryAccount admin, Guid user, CancellationToken cancellationToken);

    Task<AdminChangeOutcome> SetEnabledAsync(DirectoryAccount admin, Guid user, bool enabled, CancellationToken cancellationToken);
}

/// <summary>Directory text helpers for the admin console.</summary>
public static class AdminDirectoryText
{
    public const string AllUsersFilter = "(&(objectCategory=person)(objectClass=user))";

    /// <summary>The LDAP filter for a search box entry: a substring match on display name, username, UPN and mail.</summary>
    public static string UserSearchFilter(string? text)
    {
        text = text?.Trim();
        if (string.IsNullOrEmpty(text))
        {
            return AllUsersFilter;
        }

        var value = LdapFilter.Escape(text);
        return $"(&(objectCategory=person)(objectClass=user)(|(displayName=*{value}*)(sAMAccountName=*{value}*)(userPrincipalName=*{value}*)(mail=*{value}*)))";
    }

    /// <summary>krbtgt (RID 502) and the per-RODC krbtgt_NNNNN accounts. SHIP never changes them.</summary>
    public static bool IsCriticalAccount(string sid, string samAccountName)
    {
        ArgumentNullException.ThrowIfNull(sid);
        ArgumentNullException.ThrowIfNull(samAccountName);
        return sid.EndsWith("-502", StringComparison.Ordinal) ||
               samAccountName.Equals("krbtgt", StringComparison.OrdinalIgnoreCase) ||
               samAccountName.StartsWith("krbtgt_", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// The container of an object as a readable path, the way ADUC shows it:
    /// <c>CN=Ann,OU=Staff,OU=Home,DC=example,DC=test</c> gives <c>example.test/Home/Staff</c>.
    /// </summary>
    public static string ContainerPath(string distinguishedName)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        var parts = SplitRdns(distinguishedName);
        var domain = string.Join('.', parts.Where(IsDomainComponent).Select(DistinguishedNames.FirstValue));
        var containers = parts.Skip(1).Where(part => !IsDomainComponent(part)).Select(DistinguishedNames.FirstValue).Reverse();
        return string.Join('/', new[] { domain }.Where(part => part.Length > 0).Concat(containers));

        static bool IsDomainComponent(string rdn) => rdn.StartsWith("DC=", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Splits a DN into its RDNs at unescaped commas.</summary>
    internal static List<string> SplitRdns(string distinguishedName)
    {
        var parts = new List<string>();
        var start = 0;
        for (var i = 0; i < distinguishedName.Length; i++)
        {
            if (distinguishedName[i] == '\\')
            {
                i++;
            }
            else if (distinguishedName[i] == ',')
            {
                parts.Add(distinguishedName[start..i].Trim());
                start = i + 1;
            }
        }

        parts.Add(distinguishedName[start..].Trim());
        return parts;
    }
}
