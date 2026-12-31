using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.People;
using Ship.Broker.Core.Recovery;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// Opens a user for the helpdesk and decides whether the helpdesk may act on them. The user is read as the helpdesk user, so
/// they only get what Active Directory lets them see, and must be in <see cref="HelpdeskPolicy.ScopeOus"/>. The helpdesk never
/// acts on its own account, krbtgt or built-in accounts, protected accounts (adminCount, or a member of a protected group),
/// members of the admin group or of a helpdesk group. Membership comes from the account's token groups as the broker reads
/// them (which works for locked-out accounts too); when it can't be read, or a group can't be found, the account counts as
/// protected.
/// </summary>
public sealed partial class HelpdeskTargets(
    IAdminDirectory directory, IRecoveryDirectory recovery, IOptionsMonitor<AdminPolicy> adminPolicy, ILogger<HelpdeskTargets> logger)
{
    public const string ProtectedMessage =
        "The helpdesk can't change this account: it belongs to an administrator, someone on the helpdesk, or the system. Ask an administrator.";

    public const string UnknownMessage =
        "SHIP couldn't check whether this account is protected, so the helpdesk can't change it right now. Try again, or ask an administrator.";

    public const string AppAccountMessage =
        "This is an app account, so the helpdesk can't change it. An administrator can, with Connect an app or in the admin console.";

    public const string OwnAccountMessage = "That's your own account. Use My profile for it, or ask someone else on the helpdesk.";

    // The built-in Administrator, Guest and krbtgt.
    private static readonly HashSet<string> BuiltInRids = ["500", "501", "502"];

    /// <summary>The user as <paramref name="helpdesk"/> can read them, or null when there's no such user, they can't see it, or it's outside the scope.</summary>
    public async Task<HelpdeskTarget?> ReadAsync(DirectoryAccount helpdesk, HelpdeskPolicy policy, AdminTarget target, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(helpdesk);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(target);
        var user = await directory.GetUserAsync(helpdesk, target, cancellationToken);
        if (user is null || !InScope(user.DistinguishedName, policy.Scope))
        {
            return null;
        }

        user = user with { IsCritical = AdminDirectoryText.IsCriticalAccount(user.Summary.Sid, user.Summary.SamAccountName) };
        Operations.AuditScope.AddTarget(user.Summary.Id, user.Summary.Sid);
        var (account, refusal, reason) = await CheckAsync(helpdesk, policy, user, cancellationToken);
        return new HelpdeskTarget(user, account, refusal, reason);
    }

    /// <summary>
    /// Whether the helpdesk may act on <paramref name="user"/> (already read as <paramref name="helpdesk"/>): in scope, and
    /// none of the accounts it never changes. Records nothing.
    /// </summary>
    public async Task<bool> MayManageAsync(DirectoryAccount helpdesk, HelpdeskPolicy policy, AdminUserDetails user, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(helpdesk);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(user);
        return InScope(user.DistinguishedName, policy.Scope) && !AdminDirectoryText.IsCriticalAccount(user.Summary.Sid, user.Summary.SamAccountName) &&
               (await CheckAsync(helpdesk, policy, user, cancellationToken)).Refusal is null;
    }

    /// <summary>
    /// Why <paramref name="admin"/> can't invite <paramref name="user"/> by link, or null: the accounts the helpdesk never
    /// changes, whatever the OU scope, since whoever holds the link gets the account.
    /// </summary>
    public async Task<string?> UninvitableAsync(DirectoryAccount admin, HelpdeskPolicy policy, AdminUserDetails user, CancellationToken cancellationToken) =>
        (await CheckAsync(admin, policy, user, cancellationToken)).Reason;

    /// <summary>Whether <paramref name="distinguishedName"/> is in one of the scope OUs. An empty scope holds nobody.</summary>
    public static bool InScope(string distinguishedName, IReadOnlyList<string> scope)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        ArgumentNullException.ThrowIfNull(scope);
        return scope.Any(ou => !string.IsNullOrWhiteSpace(ou) && PeopleDirectoryText.IsWithin(distinguishedName, ou.Trim()));
    }

    /// <summary>What a search may show without opening the account: not the helpdesk user, built in, critical or marked protected.</summary>
    public static bool MayList(AdminUserSummary user, DirectoryAccount helpdesk)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(helpdesk);
        return !user.IsProtected && !IsBuiltIn(user.Sid, user.SamAccountName) &&
               !string.Equals(user.Sid, helpdesk.Sid, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsBuiltIn(string sid, string samAccountName) =>
        BuiltInRids.Contains(sid[(sid.LastIndexOf('-') + 1)..]) || samAccountName.EndsWith('$') ||
        AdminDirectoryText.IsCriticalAccount(sid, samAccountName);

    private async Task<(RecoveryAccount? Account, string? Refusal, string? Reason)> CheckAsync(
        DirectoryAccount helpdesk, HelpdeskPolicy policy, AdminUserDetails user, CancellationToken cancellationToken)
    {
        var summary = user.Summary;
        if (string.Equals(summary.Sid, helpdesk.Sid, StringComparison.OrdinalIgnoreCase))
        {
            return (null, OwnAccountMessage, "the helpdesk user's own account");
        }

        if (IsBuiltIn(summary.Sid, summary.SamAccountName))
        {
            return (null, ProtectedMessage, "a built-in or critical account");
        }

        if (summary.IsProtected)
        {
            return (null, ProtectedMessage, "a protected account (adminCount=1)");
        }

        RecoveryAccount? account;
        try
        {
            account = await recovery.FindRecoveryAccountBySidAsync(summary.Sid, cancellationToken);
        }
#pragma warning disable CA1031 // Not knowing whether the account is protected refuses, whatever went wrong.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogUnreadable(logger, ex, helpdesk.SamAccountName, summary.SamAccountName);
            return (null, UnknownMessage, "its group membership couldn't be read");
        }

        if (account is null || !string.Equals(account.Account.Sid, summary.Sid, StringComparison.OrdinalIgnoreCase))
        {
            return (null, UnknownMessage, "its group membership couldn't be read");
        }

        // Its password reads the directory ("Connect an app"), so it isn't the helpdesk's to reset.
        if (account.Account.IsAppAccount)
        {
            return (account, AppAccountMessage, "an app account");
        }

        if (RecoveryEligibility.IsProtected(account))
        {
            return (account, ProtectedMessage, account.GroupSids is null
                ? "its group membership couldn't be read"
                : "a protected account (adminCount=1, or a member of a protected group)");
        }

        // The admin console's group and the helpdesk's own: SHIP admins and fellow helpdesk members are out of reach.
        var admin = adminPolicy.CurrentOrNull();
        if (admin is null)
        {
            return (account, UnknownMessage, "the Admin section can't be used, so whether it's an admin can't be told");
        }

        IReadOnlyList<string> groups = admin.ConsoleEnabled ? [admin.Group!.Trim(), .. policy.GroupNames] : policy.GroupNames;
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
                LogUnreadable(logger, ex, helpdesk.SamAccountName, summary.SamAccountName);
                sid = null;
            }

            if (sid is null)
            {
                return (account, UnknownMessage, $"the group '{group}' wasn't found, so membership of it can't be ruled out");
            }

            if (account.GroupSids!.Contains(sid, StringComparer.OrdinalIgnoreCase))
            {
                return (account, ProtectedMessage, $"a member of '{group}'");
            }
        }

        return (account, null, null);
    }

    [LoggerMessage(EventId = 7574, Level = LogLevel.Error, Message = "Helpdesk {Helpdesk}: whether {Account} is protected couldn't be read, so the helpdesk may not change it.")]
    private static partial void LogUnreadable(ILogger logger, Exception exception, string helpdesk, string account);
}
