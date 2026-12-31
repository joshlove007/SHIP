using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Helpdesk;
using Ship.Broker.Core.People;
using Ship.Broker.Core.Recovery;
using Ship.Channel;
using Ship.Core.Directory;

namespace Ship.Broker.Core.Family;

/// <summary>
/// Finds kids and decides whether anyone may act on one through family accounts. A kid is a user account inside
/// <see cref="FamilyPolicy.KidOus"/> that isn't critical, built in, protected (adminCount, or a member of a protected group),
/// a member of the admin group or a helpdesk group. Membership comes from the account's token groups as the broker reads them;
/// when it can't be read, or one of those groups can't be found, the account counts as protected. A parent is someone the
/// kid names in <see cref="FamilyPolicy.ParentAttribute"/> (matched by objectGUID, or by the exact DN when the session
/// doesn't carry one) who isn't inside the kids' OUs themselves.
/// </summary>
public sealed partial class FamilyKids(
    IFamilyDirectory directory,
    IRecoveryDirectory recovery,
    IOptionsMonitor<AdminPolicy> adminPolicy,
    IOptionsMonitor<HelpdeskPolicy> helpdeskPolicy,
    ILogger<FamilyKids> logger)
{
    /// <summary>The most kids one search lists.</summary>
    public const int MaxKids = 200;

    /// <summary>The most parent links SHIP reads on one kid; more counts as unreadable.</summary>
    public const int MaxParentValues = 10;

    private const string UserFilter = "(&(objectCategory=person)(objectClass=user)(!(objectClass=computer)))";

    // The built-in Administrator, Guest and krbtgt.
    private static readonly HashSet<string> BuiltInRids = ["500", "501", "502"];

    private static readonly string[] BaseAttributes =
    [
        "objectGUID", "objectSid", "objectClass", "sAMAccountName", "displayName", "userAccountControl", "adminCount", "isCriticalSystemObject",
        "logonHours", "lastLogonTimestamp", "lockoutTime", "msDS-User-Account-Control-Computed", "givenName", "sn",
    ];

    public IFamilyDirectory Directory => directory;

    /// <summary>What a kid read asks for under <paramref name="policy"/>.</summary>
    public static IReadOnlyList<string> Attributes(FamilyPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return [.. BaseAttributes, policy.ParentAttributeName];
    }

    /// <summary>The user with this objectGUID as the broker reads it, or null when there's none.</summary>
    public async Task<FamilyKidEntry?> ReadAsync(Guid id, FamilyPolicy policy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(policy);
        var entry = await directory.ReadAsync(id, Attributes(policy), cancellationToken);
        return entry is null ? null : ToKid(entry, policy);
    }

    /// <summary>
    /// The users in the kids' OUs (only those naming <paramref name="parent"/> as a parent, when given), each once, at most
    /// <see cref="MaxKids"/>, and whether there were more. An OU inside another listed one isn't searched again. Nothing is
    /// checked here beyond the search: callers check each one.
    /// </summary>
    public Task<(IReadOnlyList<FamilyKidEntry> Kids, bool Truncated)> SearchAsync(FamilyPolicy policy, DirectoryAccount? parent, CancellationToken cancellationToken) =>
        SearchByParentDnAsync(policy, parent?.DistinguishedName, cancellationToken);

    /// <summary><see cref="SearchAsync"/> with the parent named by distinguished name alone.</summary>
    public async Task<(IReadOnlyList<FamilyKidEntry> Kids, bool Truncated)> SearchByParentDnAsync(FamilyPolicy policy, string? parentDn, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(policy);
        var filter = parentDn is null
            ? UserFilter
            : $"(&{UserFilter}({policy.ParentAttributeName}={LdapFilter.Escape(parentDn)}))";
        var page = await directory.SearchAsync(Outermost(policy.Ous), filter, Attributes(policy), MaxKids, cancellationToken);
        var kids = page.Entries.Select(entry => ToKid(entry, policy)).OfType<FamilyKidEntry>().DistinctBy(kid => kid.Id).ToList();
        return (kids, page.More);
    }

    // The OUs that aren't inside another one listed (the first of two that are the same), so no account is found twice.
    private static List<string> Outermost(IReadOnlyList<string> ous) =>
        [.. ous.Where((ou, i) => !ous.Where((other, j) => j != i && LdapDn.IsWithin(ou, other) && (j < i || !LdapDn.IsWithin(other, ou))).Any())];

    /// <summary>The kids' fine-grained password policy's objectGUID, when one with <see cref="FamilyPolicy.PasswordPolicy"/>'s name exists.</summary>
    public async Task<Guid?> PasswordPolicyAsync(FamilyPolicy policy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(policy);
        if (policy.PasswordPolicy?.Trim() is not { Length: > 0 } name)
        {
            return null;
        }

        var page = await directory.SearchAsync([], $"(&(objectClass=msDS-PasswordSettings)(cn={LdapFilter.Escape(name)}))", ["objectGUID"], 2, cancellationToken);
        return page.Entries is [var only] ? AdminObjects.Id(only) : null;
    }

    /// <summary>Whether <paramref name="kid"/> names <paramref name="parent"/> as a parent. A list SHIP couldn't read whole names nobody.</summary>
    public static bool IsParentOf(FamilyKidEntry kid, DirectoryAccount parent)
    {
        ArgumentNullException.ThrowIfNull(kid);
        ArgumentNullException.ThrowIfNull(parent);
        if (kid.ParentsTruncated || string.Equals(kid.Sid, parent.Sid, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return kid.Parents.Any(link => link.Id is { } id && parent.ObjectGuid is { } parentId
            ? id == parentId
            : AdminDirectoryText.SameDn(link.DistinguishedName, parent.DistinguishedName));
    }

    /// <summary>
    /// Whether <paramref name="distinguishedName"/> (plain or extended) is inside one of the kids' OUs, compared the way LDAP
    /// does, so <c>OU=Kids\2C Home</c> in the settings is the directory's <c>OU=Kids\, Home</c>.
    /// </summary>
    public static bool InKidOus(string distinguishedName, FamilyPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        ArgumentNullException.ThrowIfNull(policy);
        var plain = AdminObjectText.ParseLink(distinguishedName).DistinguishedName;
        return policy.Ous.Any(ou => LdapDn.IsWithin(plain, ou));
    }

    /// <summary>
    /// Why nobody may act on <paramref name="kid"/> through family accounts, for the event log; null when they may. Outside the
    /// kids' OUs, critical, built in or protected, an admin, on the helpdesk, or anything SHIP can't establish, refuses.
    /// </summary>
    public async Task<string?> RefusalAsync(FamilyKidEntry kid, FamilyPolicy policy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(kid);
        ArgumentNullException.ThrowIfNull(policy);
        if (!InKidOus(kid.Entry.DistinguishedName, policy))
        {
            return "it isn't in the kids' OUs";
        }

        if (AccountAttributeText.IsCriticalSystemObject(kid.Entry.Text("isCriticalSystemObject")) || AdminDirectoryText.IsCriticalAccount(kid.Sid, kid.SamAccountName) ||
            BuiltInRids.Contains(kid.Sid[(kid.Sid.LastIndexOf('-') + 1)..]) || kid.SamAccountName.EndsWith('$'))
        {
            return "a built-in or critical account";
        }

        if (AccountAttributeText.IsProtected(kid.Entry.Text("adminCount")))
        {
            return "a protected account (adminCount=1)";
        }

        RecoveryAccount? account;
        try
        {
            account = await recovery.FindRecoveryAccountBySidAsync(kid.Sid, cancellationToken);
        }
#pragma warning disable CA1031 // Not knowing whether the account is protected refuses, whatever went wrong.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogUnreadable(logger, ex, kid.Label);
            return "its group membership couldn't be read";
        }

        if (account is null || !string.Equals(account.Account.Sid, kid.Sid, StringComparison.OrdinalIgnoreCase) || account.GroupSids is null)
        {
            return "its group membership couldn't be read";
        }

        // Its password reads the directory ("Connect an app"), so nobody changes it through family accounts.
        if (account.Account.IsAppAccount)
        {
            return "an app account";
        }

        // Read later than the kid: if it moved out of the kids' OUs meanwhile, that's where it is now.
        if (!InKidOus(account.Account.DistinguishedName, policy))
        {
            return "it isn't in the kids' OUs";
        }

        if (RecoveryEligibility.IsProtected(account))
        {
            return "a protected account (adminCount=1, or a member of a protected group)";
        }

        // SHIP's admins and the helpdesk are never kids. Their sections are read leniently, but one that can't be used means
        // membership of its groups can't be ruled out, so nobody is treated as a kid until it's fixed.
        if (adminPolicy.CurrentOrNull() is not { } admin)
        {
            return "the Admin section can't be used, so whether it's an admin can't be told";
        }

        if (helpdeskPolicy.CurrentOrNull() is not { } helpdesk)
        {
            return "the Helpdesk section can't be used, so whether it's on the helpdesk can't be told";
        }

        // Helpdesk groups count even while the helpdesk is off: whatever Active Directory delegated to them is still there.
        List<string> groups = [.. admin.ConsoleEnabled ? [admin.Group!.Trim()] : Array.Empty<string>(), .. helpdesk.GroupNames];
        foreach (var group in groups)
        {
            string? sid;
            try
            {
                sid = await recovery.FindGroupSidAsync(group, cancellationToken);
            }
#pragma warning disable CA1031 // A group that can't be looked up can't be ruled out.
            catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
            {
                LogUnreadable(logger, ex, kid.Label);
                sid = null;
            }

            if (sid is null)
            {
                return $"the group '{group}' wasn't found, so membership of it can't be ruled out";
            }

            if (account.GroupSids.Contains(sid, StringComparer.OrdinalIgnoreCase))
            {
                return $"a member of '{group}'";
            }
        }

        return null;
    }

    private static FamilyKidEntry? ToKid(AdminEntry entry, FamilyPolicy policy)
    {
        var classes = entry.Texts("objectClass");
        if (AdminObjects.Id(entry) is not { } id || AdminObjectText.SidText(entry.Bytes("objectSid")) is not { } sid ||
            !classes.Contains("user", StringComparer.OrdinalIgnoreCase) || classes.Contains("computer", StringComparer.OrdinalIgnoreCase) ||
            entry.Text("sAMAccountName") is not { Length: > 0 } sam)
        {
            return null;
        }

        var parentAttribute = policy.ParentAttributeName;
        var values = entry.Texts(parentAttribute);
        var truncated = entry.IsTruncated(parentAttribute) || values.Count > MaxParentValues;
        return new FamilyKidEntry(
            entry,
            id,
            sid,
            sam,
            entry.Text("displayName") is { Length: > 0 } name ? name : sam,
            AccountAttributeText.UserAccountControl(entry.Text("userAccountControl")),
            [.. values.Take(MaxParentValues).Select(AdminObjectText.ParseLink)],
            truncated);
    }

    [LoggerMessage(EventId = 7666, Level = LogLevel.Error, Message = "Family accounts: whether {Account} is protected couldn't be read, so nobody may change it through family accounts.")]
    private static partial void LogUnreadable(ILogger logger, Exception exception, string account);
}
