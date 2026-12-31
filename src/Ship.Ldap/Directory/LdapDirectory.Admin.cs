using System.Globalization;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.DirectoryText;
using Ship.Channel;
using Ship.Core.Directory;
using Ship.Ldap.Client;
using Ship.Ldap.Filters;

namespace Ship.Ldap.Directory;

// The directory admin console. Ship.Broker.Core has already checked the admin group, the protected-account rules and the
// recent sign-in. Without a broker the changes can't run as the admin, so they use the service account's rights, and only
// for accounts in DirectLdap:AdminOus (none by default, which leaves the console read-only). Searches and details are read
// with the service account too. Targets are named by objectGUID (entryUUID) or SID, never by a DN from the portal.
internal sealed partial class LdapDirectory : IAdminDirectory
{
    private string[] AdminSummaryAttributes => _ad
        ? [.. AccountAttributes, "mail", "msDS-User-Account-Control-Computed", "lockoutTime", "adminCount"]
        : [.. AccountAttributes];

    private string[] AdminDetailAttributes =>
    [
        .. AdminSummaryAttributes,
        .. MapAll(["givenName", "sn", "initials", "description", "title", "department", "company", "physicalDeliveryOfficeName", "telephoneNumber", "mobile", "whenCreated"]),
        .. _ad
            ? (string[])["memberOf", "pwdLastSet", "msDS-UserPasswordExpiryTimeComputed", "lastLogonTimestamp"]
            : ["pwdChangedTime", "pwdReset", "uid"],
    ];

    public Task<bool> IsMemberOfGroupAsync(DirectoryAccount account, string group, CancellationToken cancellationToken) =>
        AsServiceAccount(async session =>
        {
            var member = await IsAccountInGroupAsync(session, account, group, cancellationToken);
            if (member is null)
            {
                LogAdminGroupMissing(_logger, group);
            }

            return member == true;
        }, cancellationToken);

    // Users only: anything else counts as unreadable.
    public Task<bool?> IsSidInGroupAsync(string sid, string group, CancellationToken cancellationToken) =>
        AsServiceAccount<bool?>(async session =>
            await FindUserBySidAsync(session, sid, AccountAttributes, cancellationToken) is { } entry
                ? await IsMemberAsync(session, await GroupsOfAsync(session, entry, cancellationToken), group, cancellationToken)
                : null, cancellationToken);

    public Task<AdminUserSearchResult> SearchUsersAsync(DirectoryAccount admin, AdminUserSearch search, CancellationToken cancellationToken) =>
        AsServiceAccount(async session =>
        {
            var filter = await FilterAsync(session, search.LdapFilter, cancellationToken);
            var found = (await session.SearchAsync(BaseDn, LdapScope.Subtree, filter, AdminSummaryAttributes, AdminSearchUsersOperation.MaxScannedResults, cancellationToken))
                .Where(entry => !IsServiceAccount(entry))
                .Select(ToAdminSummary)
                .OrderBy(user => user.DisplayName, StringComparer.CurrentCultureIgnoreCase)
                .ThenBy(user => user.SamAccountName, StringComparer.OrdinalIgnoreCase)
                .ToList();
            var skip = search.Page * search.PageSize;
            return new AdminUserSearchResult([.. found.Skip(skip).Take(search.PageSize)], search.Page, search.PageSize, found.Count > skip + search.PageSize);
        }, cancellationToken);

    public Task<AdminUserDetails?> GetUserAsync(DirectoryAccount admin, AdminTarget target, CancellationToken cancellationToken) =>
        AsServiceAccount(async session =>
        {
            var entry = target.ObjectGuid is { } id
                ? await FindUserByIdAsync(session, id, AdminDetailAttributes, cancellationToken)
                : await FindUserBySidAsync(session, target.Sid!, AdminDetailAttributes, cancellationToken);
            return entry is null ? null : await ToAdminDetailsAsync(session, entry, cancellationToken);
        }, cancellationToken);

    public Task<AdminChangeOutcome> ResetPasswordAsync(
        DirectoryAccount admin, Guid user, string newPassword, bool mustChangeAtNextSignIn, bool unlock, CancellationToken cancellationToken) =>
        ChangeAsync(admin, user, "reset password", isPasswordChange: true, async (session, entry) =>
        {
            // Windows ignores pwdLastSet = 0 when the password is set never to expire, so refuse rather than claim it worked.
            // A userAccountControl that can't be read counts as "never expires": refused rather than claimed to work.
            if (_ad && mustChangeAtNextSignIn && ((UserAccountControl(entry) ?? DontExpirePassword) & DontExpirePassword) != 0)
            {
                return AdminChangeOutcome.MustChangeNotPossible;
            }

            await SetPasswordAsync(session, entry.DistinguishedName, newPassword, hints: null, cancellationToken);
            try
            {
                if (mustChangeAtNextSignIn)
                {
                    // OpenLDAP: ppolicy's pwdReset, which only ppolicy-enabled servers know.
                    await session.ModifyAsync(entry.DistinguishedName, [_ad ? LdapModification.Replace("pwdLastSet", "0") : LdapModification.Replace("pwdReset", "TRUE")], null, cancellationToken);
                }

                if (unlock)
                {
                    await UnlockAsync(session, entry.DistinguishedName, cancellationToken);
                }

                return AdminChangeOutcome.Done;
            }
            catch (LdapResultException ex)
            {
                LogAdminChangeFailed(_logger, admin.SamAccountName, "must change / unlock after a password reset", user, ex.ResultCode.ToString(CultureInfo.InvariantCulture), ex.DiagnosticMessage);
                return AdminChangeOutcome.PartiallyApplied;
            }
        }, cancellationToken);

    public Task<AdminChangeOutcome> UnlockAsync(DirectoryAccount admin, Guid user, CancellationToken cancellationToken) =>
        ChangeAsync(admin, user, "unlock", isPasswordChange: false, async (session, entry) =>
        {
            await UnlockAsync(session, entry.DistinguishedName, cancellationToken);
            return AdminChangeOutcome.Done;
        }, cancellationToken);

    public Task<AdminChangeOutcome> SetEnabledAsync(DirectoryAccount admin, Guid user, bool enabled, CancellationToken cancellationToken) =>
        ChangeAsync(admin, user, enabled ? "enable" : "disable", isPasswordChange: false, async (session, entry) =>
        {
            if (!_ad)
            {
                try
                {
                    // Deleting the exact permanent-lock value only enables a disabled account, never undoes a lockout.
                    await session.ModifyAsync(entry.DistinguishedName,
                        [enabled ? LdapModification.Delete("pwdAccountLockedTime", OpenLdapFilter.PermanentLock) : LdapModification.Replace("pwdAccountLockedTime", OpenLdapFilter.PermanentLock)],
                        null, cancellationToken);
                }
                catch (LdapResultException ex) when (enabled && ex.ResultCode == LdapResultCodes.NoSuchAttribute)
                {
                    // Already enabled.
                }

                return AdminChangeOutcome.Done;
            }

            // Flip one bit without undoing a change someone else made meanwhile: delete the exact value read and add the new
            // one in a single modify, which the directory applies atomically and refuses (noSuchAttribute) if it has changed.
            // Then it's a conflict: the caller reads the user again and checks it (protected, scope) before trying again.
            var current = await ReadAsync(session, entry.DistinguishedName, UsersFilter, ["userAccountControl"], cancellationToken);
            if (current is null || !int.TryParse(current.Text("userAccountControl"), CultureInfo.InvariantCulture, out var flags))
            {
                return AdminChangeOutcome.NotFound;
            }

            var updated = enabled ? flags & ~AccountDisabled : flags | AccountDisabled;
            if (updated == flags)
            {
                return AdminChangeOutcome.Done;
            }

            try
            {
                await session.ModifyAsync(entry.DistinguishedName,
                [
                    LdapModification.Delete("userAccountControl", flags.ToString(CultureInfo.InvariantCulture)),
                    LdapModification.Add("userAccountControl", updated.ToString(CultureInfo.InvariantCulture)),
                ], null, cancellationToken);
                return AdminChangeOutcome.Done;
            }
            catch (LdapResultException ex) when (ex.ResultCode == LdapResultCodes.NoSuchAttribute)
            {
                return AdminChangeOutcome.Conflict;
            }
        }, cancellationToken);

    /// <summary>Whether an admin change may touch the account at <paramref name="distinguishedName"/>: it's in one of <see cref="DirectLdapPolicy.AdminOus"/>.</summary>
    private bool MayChange(string distinguishedName) =>
        !IsServiceAccount(distinguishedName) &&
        _policy.CurrentValue.AdminOus.Any(ou => LdapConnectionSettings.IsDistinguishedName(ou) && LdapDn.IsWithin(distinguishedName, ou));

    /// <summary>
    /// Finds the target by id, checks it's in <see cref="DirectLdapPolicy.AdminOus"/>, then runs <paramref name="change"/>
    /// with the service account. Directory errors become outcomes.
    /// </summary>
    private async Task<AdminChangeOutcome> ChangeAsync(
        DirectoryAccount admin, Guid user, string action, bool isPasswordChange, Func<ILdapSession, LdapEntry, Task<AdminChangeOutcome>> change, CancellationToken cancellationToken)
    {
        try
        {
            return await AsServiceAccount(async session =>
            {
                if (await FindUserByIdAsync(session, user, [.. AccountAttributes, "userAccountControl"], cancellationToken) is not { } entry)
                {
                    return AdminChangeOutcome.NotFound;
                }

                if (!MayChange(entry.DistinguishedName))
                {
                    LogOutsideAdminOus(_logger, admin.SamAccountName, action, entry.Text(LoginAttribute) ?? user.ToString("D"));
                    return AdminChangeOutcome.AccessDenied;
                }

                return await change(session, entry);
            }, cancellationToken);
        }
        catch (LdapResultException ex)
        {
            LogAdminChangeFailed(_logger, admin.SamAccountName, action, user, ex.ResultCode.ToString(CultureInfo.InvariantCulture), ex.DiagnosticMessage);
            return ex.ResultCode switch
            {
                LdapResultCodes.InsufficientAccessRights => AdminChangeOutcome.AccessDenied,
                LdapResultCodes.NoSuchObject => AdminChangeOutcome.NotFound,
                // Active Directory reports a password that breaks the domain's rules as either, with 0000052D in the
                // message; ppolicy says constraintViolation.
                LdapResultCodes.ConstraintViolation when isPasswordChange => AdminChangeOutcome.PasswordRejected,
                LdapResultCodes.UnwillingToPerform when isPasswordChange && (!_ad || ex.Mentions(ErrorPasswordRestriction)) => AdminChangeOutcome.PasswordRejected,
                _ => AdminChangeOutcome.Failed,
            };
        }
    }

    /// <summary>Whether the account is in the group, nested membership included; null when the group isn't found.</summary>
    private async Task<bool?> IsAccountInGroupAsync(ILdapSession session, DirectoryAccount account, string group, CancellationToken cancellationToken)
    {
        if (await FindUserBySidAsync(session, account.Sid, AccountAttributes, cancellationToken) is not { } entry ||
            !LdapDn.AreEqual(entry.DistinguishedName, account.DistinguishedName))
        {
            return await GroupSidAsync(session, group, cancellationToken) is null ? null : false;
        }

        return await IsMemberAsync(session, await GroupsOfAsync(session, entry, cancellationToken), group, cancellationToken);
    }

    private AdminUserSummary ToAdminSummary(LdapEntry entry)
    {
        var account = ToAccount(entry);
        return new AdminUserSummary(
            ReadId(entry),
            account.Sid,
            account.DisplayName,
            account.SamAccountName,
            account.UserPrincipalName,
            entry.Text("mail"),
            AdminDirectoryText.ContainerPath(entry.DistinguishedName),
            account.IsEnabled,
            IsLockedOut(entry),
            _ad && AccountAttributeText.IsProtected(entry.Text("adminCount")));
    }

    private async Task<AdminUserDetails> ToAdminDetailsAsync(ILdapSession session, LdapEntry entry, CancellationToken cancellationToken)
    {
        var summary = ToAdminSummary(entry);
        if (!summary.IsProtected && await IsProtectedByPolicyAsync(session, await GroupsOfAsync(session, entry, cancellationToken), cancellationToken))
        {
            summary = summary with { IsProtected = true };
        }

        var state = await PasswordStateAsync(session, entry, cancellationToken);
        List<AdminGroupMembership> groups = _ad
            ? [.. entry.Texts("memberOf").Select(dn => new AdminGroupMembership(DistinguishedNames.FirstValue(dn), dn))]
            : [.. (await DirectGroupsAsync(session, entry, cancellationToken))];
        return new AdminUserDetails(
            summary,
            entry.DistinguishedName,
            Text(entry, "givenName"),
            Text(entry, "sn"),
            Text(entry, "initials"),
            Texts(entry, "description").FirstOrDefault(text => !text.StartsWith(RegistrationMarkerPrefix, StringComparison.Ordinal)),
            Text(entry, "title"),
            Text(entry, "department"),
            Text(entry, "company"),
            Text(entry, "physicalDeliveryOfficeName"),
            Text(entry, "telephoneNumber"),
            Text(entry, "mobile"),
            [.. groups.OrderBy(group => group.Name, StringComparer.CurrentCultureIgnoreCase)],
            state.LastSet,
            state.Expires,
            state.NeverExpires,
            state.MustChange,
            summary.LockedOut ? (_ad ? FileTime(entry.Text("lockoutTime")) : GeneralizedTime(entry.Text("pwdAccountLockedTime"))) : null,
            _ad ? FileTime(entry.Text("lastLogonTimestamp")) : null,
            GeneralizedTime(Text(entry, "whenCreated")),
            IsCritical: false);
    }

    /// <summary>The start of the marker self-registration writes (into description, in OpenLDAP), which isn't shown as one.</summary>
    private const string RegistrationMarkerPrefix = "SHIP self-registration ";

    private async Task<IEnumerable<AdminGroupMembership>> DirectGroupsAsync(ILdapSession session, LdapEntry user, CancellationToken cancellationToken)
    {
        var dn = LdapFilter.Escape(user.DistinguishedName);
        // For display: an account with more uid values than membership is looked up by shows the groups of the first ones.
        var uids = MemberUidTerms(user) ?? string.Concat(user.Texts("uid").Take(MaxUidValues).Select(uid => $"(memberUid={LdapFilter.Escape(uid)})"));
        var terms = $"(member={dn})(uniqueMember={dn}){uids}{await PosixPrimaryGroupTermsAsync(session, user, cancellationToken)}";

        var found = await session.SearchAsync(BaseDn, LdapScope.Subtree, $"(&{GroupsFilter}(|{terms}))", ["cn"], MaxGroups, cancellationToken);
        // uniqueMember values with a unique identifier (dn#'bits'B) don't match a bare DN; shown here as well (display only).
        var withId = GroupsNaming(await UniqueMemberIndexAsync(cancellationToken), user.DistinguishedName) ?? [];
        return found.Concat(withId)
            .DistinctBy(group => LdapDn.Normalize(group.DistinguishedName), StringComparer.OrdinalIgnoreCase)
            .Select(group => new AdminGroupMembership(group.Text("cn") ?? DistinguishedNames.FirstValue(group.DistinguishedName), group.DistinguishedName));
    }

    [LoggerMessage(EventId = 7005, Level = LogLevel.Warning, Message = "The directory refused {Action} on user {User} for admin {Admin}: {Result} ({Reason}).")]
    private static partial void LogAdminChangeFailed(ILogger logger, string admin, string action, Guid user, string result, string reason);

    [LoggerMessage(EventId = 7006, Level = LogLevel.Warning, Message = "The admin group '{Group}' from the policy wasn't found, so nobody can use the directory admin console.")]
    private static partial void LogAdminGroupMissing(ILogger logger, string group);

    [LoggerMessage(EventId = 3207, Level = LogLevel.Warning, Message = "Admin {Admin}: {Action} for {Target} refused: the account isn't in DirectLdap:AdminOus, so the service account's rights may not be used on it.")]
    private static partial void LogOutsideAdminOus(ILogger logger, string admin, string action, string target);
}
