using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminLifecycle;
using Ship.Broker.Core.DirectoryText;
using Ship.Channel;

namespace Ship.Broker.Core.PasswordPolicies;

/// <summary>
/// The self-change guard for fine-grained password policies: SHIP doesn't let an admin change, apply, stop applying or
/// delete a PSO when that may leave their own account with a maximum password age that makes their password expire right
/// away while their account may not change its password ("User cannot change password"), since they then couldn't sign
/// in at all. It works out which policy wins for the admin after the change the way Active Directory does (a policy
/// applied to the account directly beats one applied through a group; then the lowest precedence; otherwise the
/// domain's), from every PSO's msDS-PSOAppliesTo and the admin's groups, and checks that the winner it finds now is the
/// admin's msDS-ResultantPSO, read with the broker's rights so it can't be hidden from them. Anything it can't read or check
/// counts against the change: an unreadable pwdLastSet or userAccountControl, their permissions or groups, a policy whose
/// msDS-PSOAppliesTo is empty (it can't be told from a hidden one) or can't all be placed, more policies than SHIP lists
/// or ones it can't read, a winner the admin can't see, or one that doesn't match (then every policy might apply). Such a
/// policy's maximum age counts as if it applied. Admins who may change their password, or whose password never expires,
/// are never held up.
/// </summary>
public sealed class PasswordPolicySelfGuard(
    PasswordSettingsObjects policies,
    AdminObjects objects,
    AdminSelfChanges selfChanges,
    IAdminLifecycleDirectory lifecycle,
    IPasswordPolicyDirectory directory,
    TimeProvider timeProvider)
{
    private static readonly string[] AccountAttributes = ["objectGUID", "userAccountControl", "pwdLastSet"];

    // objectGUIDs looked up per search when placing who policies apply to.
    private const int ResolveChunk = 100;

    // Ordered so that combining links takes the strongest: one applied to the account itself wins over anything else, and
    // one SHIP can't place might be that.
    private enum Reach
    {
        None,
        Group,
        Unknown,
        Direct,
    }

    private sealed record View(Guid Id, string DistinguishedName, int? Precedence, PasswordSettings? Settings, Reach Reach);

    /// <summary>The refusal when the policy's new precedence and settings would lock the admin out; null when they wouldn't.</summary>
    public Task<AdminSelfChanges.Refusal?> CheckChangeAsync(AdminSession admin, PasswordSettingsObject pso, PasswordSettingsValues after, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(after);
        return CheckAsync(admin, pso, (view, _) => Task.FromResult<View?>(view with { Precedence = after.Precedence, Settings = after.Settings }), cancellationToken);
    }

    /// <summary>The refusal when applying the policy to <paramref name="principals"/> (or no longer) would lock the admin out; null when it wouldn't.</summary>
    public Task<AdminSelfChanges.Refusal?> CheckAppliesToAsync(
        AdminSession admin, PasswordSettingsObject pso, IReadOnlyCollection<Guid> principals, bool add, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(pso);
        ArgumentNullException.ThrowIfNull(principals);
        return CheckAsync(admin, pso, async (view, reach) => view with
        {
            Reach = add ? Max(view.Reach, await reach([.. principals.Select(id => (Guid?)id)]))
                : pso.AppliesToUnknown || pso.AppliesTo.Count == 0 ? Reach.Unknown
                : await reach([.. pso.AppliesTo.Select(link => link.Id).Where(id => id is not { } known || !principals.Contains(known))]),
        }, cancellationToken);
    }

    /// <summary>The refusal when deleting the policy would lock the admin out (the next one, or the domain's rules, takes over); null when it wouldn't.</summary>
    public Task<AdminSelfChanges.Refusal?> CheckDeleteAsync(AdminSession admin, PasswordSettingsObject pso, CancellationToken cancellationToken) =>
        CheckAsync(admin, pso, (_, _) => Task.FromResult<View?>(null), cancellationToken);

    private async Task<AdminSelfChanges.Refusal?> CheckAsync(
        AdminSession admin, PasswordSettingsObject pso, Func<View, Func<IReadOnlyList<Guid?>, Task<Reach>>, Task<View?>> change, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(pso);
        var target = admin.AccountId is { } mine ? AdminTarget.FromGuid(mine) : AdminTarget.Parse(admin.Account.Sid);
        var account = target is null ? null : await objects.ReadInDomainAsync(admin.Account, target, objects.Rules.Without(AccountAttributes), 1, cancellationToken);
        DateTimeOffset? setAt = null;
        if (account is not null)
        {
            if (AccountAttributeText.UserAccountControl(account.Text("userAccountControl")) is { } flags && (flags & PasswordFlags.DontExpirePassword) != 0)
            {
                return null;
            }

            var pwdLastSet = account.Number("pwdLastSet");
            if (pwdLastSet == 0)
            {
                // They have to change it at next logon already, whatever the policy says.
                return null;
            }

            setAt = AdminObjectText.FileTime(pwdLastSet);
        }

        var accountId = admin.AccountId ?? (account is null ? null : AdminObjects.Id(account));
        if (accountId is { } id && await MayChangeAsync(admin, id, cancellationToken))
        {
            return null;
        }

        IReadOnlySet<string>? groups;
        try
        {
            groups = await lifecycle.GroupSidsAsync(admin.Account, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            groups = null;
        }

        var reaches = new Dictionary<Guid, Reach>();
        var sidAttributes = objects.Rules.Without(["objectGUID", "objectSid"]);

        // Looks up the objectSids of objects not seen yet in bounded searches; one that isn't found stays unknown.
        async Task ResolveAsync(IEnumerable<Guid?> ids)
        {
            var missing = ids.OfType<Guid>().Where(id => !reaches.ContainsKey(id)).Distinct().ToList();
            foreach (var chunk in missing.Chunk(ResolveChunk))
            {
                var search = new AdminEntrySearch(null, true, AdminObjectFilter.Any, string.Empty, false, true, chunk, AdminObjectText.GuidFilter(chunk), sidAttributes, chunk.Length);
                var found = await objects.SearchInDomainAsync(admin.Account, search, cancellationToken);
                var sids = new Dictionary<Guid, string?>();
                foreach (var entry in found.Entries)
                {
                    if (AdminObjects.Id(entry) is { } entryId && chunk.Contains(entryId))
                    {
                        sids[entryId] = AdminObjectText.SidText(entry.Bytes("objectSid"));
                    }
                }

                foreach (var id in chunk)
                {
                    var sid = sids.GetValueOrDefault(id);
                    reaches[id] = id == accountId || (sid is not null && string.Equals(sid, admin.Account.Sid, StringComparison.OrdinalIgnoreCase)) ? Reach.Direct
                        : sid is null || groups is null ? Reach.Unknown
                        : groups.Contains(sid) ? Reach.Group
                        : Reach.None;
                }
            }
        }

        async Task<Reach> ReachAsync(IReadOnlyList<Guid?> ids)
        {
            await ResolveAsync(ids);
            return ids.Aggregate(Reach.None, (reach, id) => Max(reach, id is { } known ? reaches[known] : Reach.Unknown));
        }

        var views = new List<View>();
        var container = await policies.ContainerAsync(admin.Account, cancellationToken);
        var complete = container is not null;
        if (container is { } found)
        {
            var (listed, truncated, skipped) = await policies.ListAsync(admin.Account, found, cancellationToken);
            complete = !truncated && !skipped;
            await ResolveAsync(listed.SelectMany(item => item.AppliesTo.Select(link => link.Id)));
            foreach (var item in listed.Where(item => item.Id != pso.Id))
            {
                views.Add(await ViewAsync(item, ReachAsync));
            }

            complete = complete && listed.Any(item => item.Id == pso.Id);
        }

        // The change is worked out from what the operation read; if the policy changed since, that's no longer what's there.
        // It's read again the same way (a list reads only the first range of a long msDS-PSOAppliesTo).
        if (await policies.ReadAsync(admin.Account, pso.Id, cancellationToken) is not { } fresh || !Same(fresh, pso))
        {
            return new AdminSelfChanges.Refusal(AdminErrorCodes.ChangedMeanwhile, "This policy changed while SHIP was checking it. Reload it and try again.",
                "the policy changed between the change's read and the self-change check");
        }

        views.Add(await ViewAsync(pso, ReachAsync));

        // What SHIP works out has to agree with what wins for them now (msDS-ResultantPSO, read with the broker's rights so
        // it can't be hidden from the admin). When it doesn't, or that can't be read, nothing SHIP read about who policies
        // apply to counts, and any of them might; when a policy the admin can't see wins, SHIP can't tell at all.
        var (resultantKnown, resultant) = await ResultantAsync(admin, cancellationToken);
        if (resultant is not null && views.All(view => !string.Equals(view.DistinguishedName, resultant, StringComparison.OrdinalIgnoreCase)))
        {
            complete = false;
        }

        var winners = Winners(views);
        var mismatch = !resultantKnown || (resultant is null
            ? winners.Count > 0
            : !(winners.Count == 1 && string.Equals(winners[0].DistinguishedName, resultant, StringComparison.OrdinalIgnoreCase)));
        if (mismatch)
        {
            views = [.. views.Select(view => view with { Reach = Reach.Unknown })];
        }

        var domain = await policies.ReadDomainAsync(admin.Account, cancellationToken);
        var changed = await change(views.Single(view => view.Id == pso.Id), ReachAsync);
        if (mismatch && changed is not null)
        {
            changed = changed with { Reach = Reach.Unknown };
        }

        // With policies SHIP didn't list, one of them might take over.
        var after = complete ? MaximumAge([.. views.Where(view => view.Id != pso.Id), .. changed is null ? Array.Empty<View>() : [changed]], domain) : null;
        if (!ExpiresNow(after, setAt))
        {
            return null;
        }

        return new AdminSelfChanges.Refusal(AdminErrorCodes.SelfAction,
            "With this change your own password would expire right away (or SHIP can't tell that it wouldn't). Your account isn't allowed to change its password (or SHIP can't tell whether it is), so you couldn't sign in. Turn off \"User cannot change password\" on your account first, or ask another admin.",
            "the change would make the admin's own password expire at once while their account may not change it, or that couldn't be ruled out");
    }

    // An empty msDS-PSOAppliesTo reads the same as one the admin isn't allowed to read, so such a policy might apply.
    private static async Task<View> ViewAsync(PasswordSettingsObject pso, Func<IReadOnlyList<Guid?>, Task<Reach>> reach) =>
        new(pso.Id, pso.Entry.DistinguishedName, pso.Precedence, pso.Settings,
            pso.AppliesToUnknown || pso.AppliesTo.Count == 0 ? Reach.Unknown : await reach([.. pso.AppliesTo.Select(link => link.Id)]));

    private static Reach Max(Reach left, Reach right) => left > right ? left : right;

    private static bool Same(PasswordSettingsObject left, PasswordSettingsObject right) =>
        left.Precedence == right.Precedence && Equals(left.Settings, right.Settings) && left.AppliesToUnknown == right.AppliesToUnknown &&
        left.AppliesTo.Select(Key).ToHashSet(StringComparer.Ordinal).SetEquals(right.AppliesTo.Select(Key));

    private static string Key(AdminObjectLink link) => link.Id?.ToString("D") ?? link.DistinguishedName.ToUpperInvariant();

    /// <summary>The policies that win among those surely applying to the admin: applied directly first, then the lowest precedence (all of them on a tie).</summary>
    private static List<View> Winners(IEnumerable<View> views)
    {
        var sure = views.Where(view => view.Reach is Reach.Direct or Reach.Group && view.Precedence is not null).ToList();
        var tier = sure.Any(view => view.Reach == Reach.Direct) ? [.. sure.Where(view => view.Reach == Reach.Direct)] : sure;
        return tier.Count == 0 ? [] : [.. tier.Where(view => view.Precedence == tier.Min(other => other.Precedence))];
    }

    /// <summary>
    /// The shortest maximum age the admin may end up with: the winner's (or the domain's when none applies), and that of every
    /// policy that might apply without SHIP being able to tell. Wrapped so that "never expires" (null inside) differs from
    /// "unknown" (null outside).
    /// </summary>
    private static Age? MaximumAge(IReadOnlyList<View> views, PasswordSettings? domain)
    {
        var winners = Winners(views);
        var candidates = new List<PasswordSettings?>();
        if (winners.Count == 0)
        {
            candidates.Add(domain);
        }
        else
        {
            candidates.AddRange(winners.Select(view => view.Settings));
        }

        candidates.AddRange(views.Where(view => view.Reach != Reach.None && !winners.Contains(view) && (view.Reach == Reach.Unknown || view.Precedence is null))
            .Select(view => view.Settings));
        if (candidates.Any(settings => settings is null))
        {
            return null;
        }

        return new Age(candidates.Select(settings => settings!.MaximumAge).Aggregate((TimeSpan?)null, (shortest, age) =>
            age is not { } value ? shortest : shortest is { } known && known <= value ? known : value));
    }

    /// <summary>A maximum password age; null inside means passwords never expire.</summary>
    private sealed record Age(TimeSpan? Maximum);

    /// <summary>Whether a password set at <paramref name="setAt"/> (null: unknown) has to be changed now under <paramref name="age"/> (null: unknown).</summary>
    private bool ExpiresNow(Age? age, DateTimeOffset? setAt)
    {
        if (age is { Maximum: null })
        {
            return false;
        }

        if (age?.Maximum is not { } maximum || setAt is not { } set)
        {
            return true;
        }

        return set.UtcTicks + Math.Min(maximum.Ticks, DateTimeOffset.MaxValue.UtcTicks - set.UtcTicks) <= timeProvider.GetUtcNow().UtcTicks;
    }

    /// <summary>
    /// The policy that wins for the admin now, by DN (null when none applies), read with the broker's rights; not known when
    /// it can't be read, or applies but can't be read itself.
    /// </summary>
    private async Task<(bool Known, string? DistinguishedName)> ResultantAsync(AdminSession admin, CancellationToken cancellationToken)
    {
        try
        {
            var read = await directory.ReadResultantPolicyAsync(admin.Account, ["objectGUID"], cancellationToken);
            return !read.Applies ? (true, null) : read.Policy is { } policy ? (true, policy.DistinguishedName) : (false, null);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return (false, null);
        }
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
}
