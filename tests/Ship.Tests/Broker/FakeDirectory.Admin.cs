using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Tests.Broker;

// The admin console: a few users to manage and an admin group, with changes recorded per admin.
internal sealed partial class FakeDirectory : IAdminDirectory
{
    public const string AdminGroup = "SHIP Admins";

    public static readonly AdminUserDetails Ann = User(1, "-2001", "Ann Example", "ann.example");

    public static readonly AdminUserDetails LockedBob = User(2, "-2002", "Bob Locked", "bob.locked", lockedOut: true);

    public static readonly AdminUserDetails ProtectedDana = User(3, "-2003", "Dana Admin", "dana.admin", isProtected: true);

    public static readonly AdminUserDetails Krbtgt = User(4, "-502", "krbtgt", "krbtgt", enabled: false, isProtected: true);

    /// <summary>The signed-in admin's own entry, as a target.</summary>
    public static readonly AdminUserDetails JordanAsTarget = User(5, "-1105", "Jordan Langley", "jordan.langley");

    private readonly List<AdminUserDetails> _adminUsers = [Ann, LockedBob, ProtectedDana, Krbtgt, JordanAsTarget];

    /// <summary>A self-registered account waiting for approval, in the console's lists and as an object.</summary>
    public AdminUserDetails AddPendingUser(string displayName, string sam, string recoveryEmail)
    {
        var user = User(60 + _adminUsers.Count, "-" + (6000 + _adminUsers.Count), displayName, sam, enabled: false) with
        {
            Description = Ship.Broker.Core.Registration.RegistrationPolicy.PendingApprovalDescription,
            Created = new DateTimeOffset(2026, 12, 16, 9, 0, 0, TimeSpan.Zero),
            PasswordLastSet = new DateTimeOffset(2026, 12, 16, 9, 0, 1, TimeSpan.Zero),
            PasswordMustChange = false,
            LastLogon = null,
        };
        _adminUsers.Add(user);
        AddPendingObject(user);
        Recovery[user.Summary.Sid] = (recoveryEmail, 0, [DomainUsers]);
        _accounts.Add(new DirectoryAccount(user.Summary.Sid, sam, user.Summary.UserPrincipalName, displayName, user.DistinguishedName, false));
        return user;
    }

    /// <summary>Group name to member SIDs, nested membership already resolved (as the S4U token does on a DC).</summary>
    public Dictionary<string, HashSet<string>> GroupMembers { get; } = new(StringComparer.OrdinalIgnoreCase) { [AdminGroup] = [Jordan.Sid] };

    /// <summary>Every call made on behalf of an admin: "operation target-or-text by admin-sam".</summary>
    public List<string> AdminCalls { get; } = [];

    public AdminUserSearch? LastSearch { get; private set; }

    public Dictionary<Guid, string> ResetPasswords { get; } = [];

    /// <summary>When set, the next change returns this instead of being applied (for example AccessDenied).</summary>
    public AdminChangeOutcome? NextChangeOutcome { get; set; }

    /// <summary>Runs once with <see cref="NextChangeOutcome"/>, like a change someone else made that caused it.</summary>
    public Action? OnForcedChange { get; set; }

    public AdminUserDetails AdminUser(Guid id) => _adminUsers.Single(user => user.Summary.Id == id);

    /// <summary>Replaces a test user's details, for example to set "password never expires".</summary>
    public void UpdateAdminUser(Guid id, Func<AdminUserDetails, AdminUserDetails> update)
    {
        var index = _adminUsers.FindIndex(user => user.Summary.Id == id);
        _adminUsers[index] = update(_adminUsers[index]);
    }

    /// <summary>Awaited before a membership check (every admin request makes one), so a test can hold a request back.</summary>
    public Func<Task>? BeforeMembershipCheck { get; set; }

    public async Task<bool> IsMemberOfGroupAsync(DirectoryAccount account, string group, CancellationToken cancellationToken)
    {
        if (BeforeMembershipCheck is { } wait)
        {
            await wait();
        }

        return GroupMembers.TryGetValue(group, out var members) && members.Contains(account.Sid);
    }

    /// <summary>True: no account's memberships can be read by SID.</summary>
    public bool SidMembershipsUnreadable { get; set; }

    // Like tokenGroups: up through the groups whose member values name it, and its primary group.
    public Task<bool?> IsSidInGroupAsync(string sid, string group, CancellationToken cancellationToken)
    {
        if (SidMembershipsUnreadable || _objects.FirstOrDefault(item => item.Text("objectSid") == sid) is not { } account)
        {
            return Task.FromResult<bool?>(null);
        }

        var seen = new HashSet<FakeObject>();
        var queue = new Queue<FakeObject>([account]);
        while (queue.TryDequeue(out var current))
        {
            foreach (var parent in _objects.Where(item => item.Values.GetValueOrDefault("member")?.Contains(current.DistinguishedName, StringComparer.OrdinalIgnoreCase) == true ||
                (current == account && account.Text("primaryGroupID") is { } rid && item.Text("objectSid") == $"{sid[..sid.LastIndexOf('-')]}-{rid}")))
            {
                if (Ship.Broker.Core.Admin.AdminPolicy.Names(group, parent.Text("sAMAccountName"), parent.DistinguishedName))
                {
                    return Task.FromResult<bool?>(true);
                }

                if (seen.Add(parent))
                {
                    queue.Enqueue(parent);
                }
            }
        }

        return Task.FromResult<bool?>(false);
    }

    public Task<AdminUserSearchResult> SearchUsersAsync(DirectoryAccount admin, AdminUserSearch search, CancellationToken cancellationToken)
    {
        LastSearch = search;
        AdminCalls.Add($"search {search.Text} by {admin.SamAccountName}");
        var matches = _adminUsers
            .Select(user => user.Summary)
            .Where(user => search.Text.Length == 0 || new[] { user.DisplayName, user.SamAccountName, user.UserPrincipalName, user.Mail }
                .Any(value => value?.Contains(search.Text, StringComparison.OrdinalIgnoreCase) == true))
            .OrderBy(user => user.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToList();
        var skip = search.Page * search.PageSize;
        return Task.FromResult(new AdminUserSearchResult([.. matches.Skip(skip).Take(search.PageSize)], search.Page, search.PageSize, matches.Count > skip + search.PageSize));
    }

    /// <summary>Users whose details can't be built because their objectSid can't be read (the directory throws, as AD does).</summary>
    public HashSet<Guid> SidUnreadable { get; } = [];

    public Task<AdminUserDetails?> GetUserAsync(DirectoryAccount admin, AdminTarget target, CancellationToken cancellationToken)
    {
        var found = _adminUsers.SingleOrDefault(user =>
            user.Summary.Id == target.ObjectGuid || string.Equals(user.Summary.Sid, target.Sid, StringComparison.OrdinalIgnoreCase));
        return found is not null && SidUnreadable.Contains(found.Summary.Id)
            ? throw new InvalidOperationException("Account has no objectSid.")
            : Task.FromResult(found);
    }

    public Task<AdminChangeOutcome> ResetPasswordAsync(
        DirectoryAccount admin, Guid user, string newPassword, bool mustChangeAtNextSignIn, bool unlock, CancellationToken cancellationToken) =>
        Change(admin, user, "reset", details =>
        {
            if (mustChangeAtNextSignIn && details.PasswordNeverExpires)
            {
                return (AdminChangeOutcome.MustChangeNotPossible, details);
            }

            if (newPassword.Length < Policy.MinimumLength)
            {
                return (AdminChangeOutcome.PasswordRejected, details);
            }

            ResetPasswords[user] = newPassword;
            return (AdminChangeOutcome.Done, details with
            {
                PasswordMustChange = mustChangeAtNextSignIn,
                // AD writes pwdLastSet 0 for "must change", which reads as never set.
                PasswordLastSet = mustChangeAtNextSignIn ? null : DateTimeOffset.UtcNow,
                Summary = unlock ? details.Summary with { LockedOut = false } : details.Summary,
            });
        });

    public Task<AdminChangeOutcome> UnlockAsync(DirectoryAccount admin, Guid user, CancellationToken cancellationToken) =>
        Change(admin, user, "unlock", details => (AdminChangeOutcome.Done, details with { Summary = details.Summary with { LockedOut = false }, LockedOutSince = null }));

    public Task<AdminChangeOutcome> SetEnabledAsync(DirectoryAccount admin, Guid user, bool enabled, CancellationToken cancellationToken) =>
        Change(admin, user, enabled ? "enable" : "disable", details => (AdminChangeOutcome.Done, details with { Summary = details.Summary with { Enabled = enabled } }));

    private Task<AdminChangeOutcome> Change(DirectoryAccount admin, Guid user, string action, Func<AdminUserDetails, (AdminChangeOutcome, AdminUserDetails)> apply)
    {
        AdminCalls.Add($"{action} {user} by {admin.SamAccountName}");
        if (NextChangeOutcome is { } forced)
        {
            NextChangeOutcome = null;
            if (OnForcedChange is { } meanwhile)
            {
                OnForcedChange = null;
                meanwhile();
            }

            return Task.FromResult(forced);
        }

        var index = _adminUsers.FindIndex(details => details.Summary.Id == user);
        if (index < 0)
        {
            return Task.FromResult(AdminChangeOutcome.NotFound);
        }

        var (outcome, updated) = apply(_adminUsers[index]);
        _adminUsers[index] = updated;
        return Task.FromResult(outcome);
    }

    private static AdminUserDetails User(int number, string rid, string displayName, string sam, bool enabled = true, bool lockedOut = false, bool isProtected = false) =>
        new(
            new AdminUserSummary(
                new Guid($"00000000-0000-0000-0000-{number:D12}"),
                "S-1-5-21-100-200-300" + rid,
                displayName,
                sam,
                $"{sam}@example.test",
                $"{sam}@example.test",
                "example.test/Staff",
                enabled,
                lockedOut,
                isProtected),
            $"CN={displayName},OU=Staff,DC=example,DC=test",
            displayName.Split(' ')[0],
            displayName.Split(' ')[^1],
            null,
            "Test account",
            "Engineer",
            "IT",
            null,
            null,
            null,
            null,
            [new AdminGroupMembership("Staff", "CN=Staff,OU=Groups,DC=example,DC=test")],
            DateTimeOffset.UtcNow.AddDays(-10),
            DateTimeOffset.UtcNow.AddDays(80),
            PasswordNeverExpires: false,
            PasswordMustChange: false,
            LockedOutSince: lockedOut ? DateTimeOffset.UtcNow.AddMinutes(-3) : null,
            LastLogon: DateTimeOffset.UtcNow.AddDays(-1),
            Created: DateTimeOffset.UtcNow.AddYears(-1),
            IsCritical: false);
}
