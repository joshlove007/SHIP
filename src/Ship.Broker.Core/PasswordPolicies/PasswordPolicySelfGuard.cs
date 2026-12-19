using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminLifecycle;
using Ship.Broker.Core.DirectoryText;
using Ship.Channel;

namespace Ship.Broker.Core.PasswordPolicies;

/// <summary>
/// The self-change guard for fine-grained password policies: SHIP doesn't let an admin change or apply a PSO that reaches
/// their own account (directly, or through a security group they're in) when its maximum age would make their password
/// expire right away and their account may not change its password ("User cannot change password"), since they then
/// couldn't sign in at all. Anything SHIP can't read counts against the change: an unreadable pwdLastSet or
/// userAccountControl, whether they may change their password, their groups, or who the policy applies to.
/// </summary>
public sealed class PasswordPolicySelfGuard(AdminObjects objects, AdminSelfChanges selfChanges, IAdminLifecycleDirectory lifecycle, TimeProvider timeProvider)
{
    private static readonly string[] AccountAttributes = ["objectGUID", "userAccountControl", "pwdLastSet"];

    /// <summary>
    /// The refusal when a policy with <paramref name="settings"/> (null when they can't all be read) that applies to
    /// <paramref name="principals"/> (objectGUIDs; null ones, or <paramref name="unknown"/>, are ones SHIP can't tell) would
    /// lock the admin out; null when it wouldn't.
    /// </summary>
    public async Task<AdminSelfChanges.Refusal?> CheckAsync(
        AdminSession admin, PasswordSettings? settings, IEnumerable<Guid?> principals, bool unknown, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(principals);
        if (settings is { MaximumAge: null })
        {
            return null;
        }

        var target = admin.AccountId is { } mine ? AdminTarget.FromGuid(mine) : AdminTarget.Parse(admin.Account.Sid);
        var account = target is null ? null : await objects.ReadInDomainAsync(admin.Account, target, objects.Rules.Without(AccountAttributes), 1, cancellationToken);
        if (!ExpiresNow(account, settings?.MaximumAge))
        {
            return null;
        }

        var accountId = admin.AccountId ?? (account is null ? null : AdminObjects.Id(account));
        if (accountId is { } id && await MayChangeAsync(admin, id, cancellationToken))
        {
            return null;
        }

        if (!await ReachesAsync(admin, principals, unknown, cancellationToken))
        {
            return null;
        }

        return new AdminSelfChanges.Refusal(AdminErrorCodes.SelfAction,
            "This policy applies to you, and with it your password would expire right away. Your account isn't allowed to change its password (or SHIP can't tell whether it is), so you couldn't sign in. Turn off \"User cannot change password\" on your account first, or ask another admin.",
            "the policy would make the admin's own password expire at once while their account may not change it, or that couldn't be read");
    }

    /// <summary>
    /// Whether the admin's password would have to be changed now under <paramref name="maximumAge"/> (null: unknown). False
    /// when "Password never expires" is on, or when pwdLastSet is 0 (they already have to change it, whatever the policy
    /// says); true when anything needed can't be read.
    /// </summary>
    private bool ExpiresNow(AdminEntry? account, TimeSpan? maximumAge)
    {
        if (account is null)
        {
            return true;
        }

        if (AccountAttributeText.UserAccountControl(account.Text("userAccountControl")) is { } flags && (flags & PasswordFlags.DontExpirePassword) != 0)
        {
            return false;
        }

        if (account.Number("pwdLastSet") is not { } pwdLastSet)
        {
            return true;
        }

        if (pwdLastSet == 0)
        {
            return false;
        }

        if (maximumAge is not { } age || AdminObjectText.FileTime(pwdLastSet) is not { } setAt)
        {
            return true;
        }

        return setAt.UtcTicks + Math.Min(age.Ticks, DateTimeOffset.MaxValue.UtcTicks - setAt.UtcTicks) <= timeProvider.GetUtcNow().UtcTicks;
    }

    private async Task<bool> MayChangeAsync(AdminSession admin, Guid account, CancellationToken cancellationToken)
    {
        try
        {
            return await selfChanges.ReadCannotChangePasswordAsync(admin, account, cancellationToken) == false;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return false;
        }
    }

    /// <summary>Whether any of the principals is the admin, or a group in their token; true when SHIP can't tell.</summary>
    private async Task<bool> ReachesAsync(AdminSession admin, IEnumerable<Guid?> principals, bool unknown, CancellationToken cancellationToken)
    {
        var ids = principals.ToList();
        if (unknown || ids.Any(id => id is null))
        {
            return true;
        }

        if (ids.Count == 0)
        {
            return false;
        }

        IReadOnlySet<string>? groups;
        try
        {
            groups = await lifecycle.GroupSidsAsync(admin.Account, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return true;
        }

        var attributes = objects.Rules.Without(["objectGUID", "objectSid"]);
        foreach (var id in ids.OfType<Guid>().Distinct())
        {
            if (admin.AccountId == id)
            {
                return true;
            }

            var entry = await objects.ReadInDomainAsync(admin.Account, AdminTarget.FromGuid(id), attributes, 1, cancellationToken);
            if (AdminObjectText.SidText(entry?.Bytes("objectSid")) is not { } sid ||
                string.Equals(sid, admin.Account.Sid, StringComparison.OrdinalIgnoreCase) || groups.Contains(sid))
            {
                return true;
            }
        }

        return false;
    }
}
