using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Security.Principal;
using System.Text;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.DirectoryText;
using Ship.Channel;

namespace Ship.Broker;

// The directory admin console. Only the admin group check runs as the broker; every read and change runs as the signed-in
// admin through S4U, so Active Directory's own permissions decide what each admin can see and do. Targets are always
// named by objectGUID or SID (<GUID=...> / <SID=...>), never by a DN from the portal.
internal sealed partial class ActiveDirectory : IAdminDirectory
{
    // Bits of msDS-User-Account-Control-Computed.
    private const int LockedOutFlag = 0x10;

    private static readonly string[] AdminSummaryAttributes =
    [
        "objectGUID", "objectSid", "sAMAccountName", "userPrincipalName", "displayName", "mail", "userAccountControl",
        "msDS-User-Account-Control-Computed", "lockoutTime", "adminCount",
    ];

    private static readonly string[] AdminDetailAttributes =
    [
        .. AdminSummaryAttributes,
        "givenName", "sn", "initials", "description", "title", "department", "company", "physicalDeliveryOfficeName",
        "telephoneNumber", "mobile", "memberOf", "pwdLastSet", "msDS-UserPasswordExpiryTimeComputed", "lastLogonTimestamp", "whenCreated",
    ];

    public Task<bool> IsMemberOfGroupAsync(DirectoryAccount account, string group, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            if (FindGroupSid(group) is not { } groupSid)
            {
                LogAdminGroupMissing(_logger, group);
                return false;
            }

            // The S4U token lists every group the account belongs to as the DC computes them, nested groups included.
            using var identity = new WindowsIdentity(S4UName(account));
            return identity.Groups?.Contains(groupSid) == true;
        }, cancellationToken);

    public Task<AdminUserSearchResult> SearchUsersAsync(DirectoryAccount admin, AdminUserSearch search, CancellationToken cancellationToken) =>
        Task.Run(() => AsAdmin(admin, connection =>
        {
            var request = new SearchRequest(_baseDn.Value, search.LdapFilter, SearchScope.Subtree, AdminSummaryAttributes);
            var paging = new PageResultRequestControl(250);
            request.Controls.Add(paging);
            var found = new List<AdminUserSummary>();
            while (true)
            {
                var response = (SearchResponse)connection.SendRequest(request);
                found.AddRange(response.Entries.Cast<SearchResultEntry>().Select(ToAdminSummary));
                var cookie = response.Controls.OfType<PageResultResponseControl>().FirstOrDefault()?.Cookie;
                if (cookie is not { Length: > 0 } || found.Count >= AdminSearchUsersOperation.MaxScannedResults)
                {
                    break;
                }

                paging.Cookie = cookie;
            }

            var sorted = found
                .OrderBy(user => user.DisplayName, StringComparer.CurrentCultureIgnoreCase)
                .ThenBy(user => user.SamAccountName, StringComparer.OrdinalIgnoreCase)
                .ToList();
            var skip = search.Page * search.PageSize;
            return new AdminUserSearchResult([.. sorted.Skip(skip).Take(search.PageSize)], search.Page, search.PageSize, sorted.Count > skip + search.PageSize);
        }), cancellationToken);

    public Task<AdminUserDetails?> GetUserAsync(DirectoryAccount admin, AdminTarget target, CancellationToken cancellationToken) =>
        Task.Run(() => AsAdmin(admin, connection =>
        {
            var dn = target.ObjectGuid is { } guid ? GuidDn(guid) : $"<SID={target.Sid}>";
            try
            {
                var response = (SearchResponse)connection.SendRequest(new SearchRequest(dn, AdminDirectoryText.AllUsersFilter, SearchScope.Base, AdminDetailAttributes));
                return response.Entries.Count == 1 ? ToAdminDetails(response.Entries[0]) : null;
            }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode is ResultCode.NoSuchObject or ResultCode.Referral)
            {
                return null;
            }
        }), cancellationToken);

    public Task<AdminChangeOutcome> ResetPasswordAsync(
        DirectoryAccount admin, Guid user, string newPassword, bool mustChangeAtNextSignIn, bool unlock, CancellationToken cancellationToken) =>
        Task.Run(() => Change(admin, user, "reset password", isPasswordChange: true, connection =>
        {
            // unicodePwd takes the quoted password as UTF-16LE, and AD only accepts it over an encrypted (here: sealed) connection.
            connection.SendRequest(new ModifyRequest(GuidDn(user), DirectoryAttributeOperation.Replace, "unicodePwd", new object[] { Encoding.Unicode.GetBytes($"\"{newPassword}\"") }));

            var followUp = new List<DirectoryAttributeModification>();
            if (mustChangeAtNextSignIn)
            {
                followUp.Add(Replace("pwdLastSet", "0"));
            }

            if (unlock)
            {
                followUp.Add(Replace("lockoutTime", "0"));
            }

            if (followUp.Count == 0)
            {
                return AdminChangeOutcome.Done;
            }

            try
            {
                connection.SendRequest(new ModifyRequest(GuidDn(user), [.. followUp]));
                return AdminChangeOutcome.Done;
            }
            catch (DirectoryOperationException ex)
            {
                LogAdminChangeFailed(_logger, admin.SamAccountName, "must change / unlock after a password reset", user, ex.Response?.ResultCode.ToString() ?? "unknown", ex.Response?.ErrorMessage ?? ex.Message);
                return AdminChangeOutcome.PartiallyApplied;
            }
        }), cancellationToken);

    public Task<AdminChangeOutcome> UnlockAsync(DirectoryAccount admin, Guid user, CancellationToken cancellationToken) =>
        Task.Run(() => Change(admin, user, "unlock", isPasswordChange: false, connection =>
        {
            connection.SendRequest(new ModifyRequest(GuidDn(user), Replace("lockoutTime", "0")));
            return AdminChangeOutcome.Done;
        }), cancellationToken);

    public Task<AdminChangeOutcome> SetEnabledAsync(DirectoryAccount admin, Guid user, bool enabled, CancellationToken cancellationToken) =>
        Task.Run(() => Change(admin, user, enabled ? "enable" : "disable", isPasswordChange: false, connection =>
        {
            var response = (SearchResponse)connection.SendRequest(new SearchRequest(GuidDn(user), AdminDirectoryText.AllUsersFilter, SearchScope.Base, "userAccountControl"));
            if (response.Entries.Count != 1 || !int.TryParse(Text(response.Entries[0], "userAccountControl"), CultureInfo.InvariantCulture, out var flags))
            {
                return AdminChangeOutcome.NotFound;
            }

            var updated = enabled ? flags & ~AccountDisabled : flags | AccountDisabled;
            if (updated != flags)
            {
                connection.SendRequest(new ModifyRequest(GuidDn(user), Replace("userAccountControl", updated.ToString(CultureInfo.InvariantCulture))));
            }

            return AdminChangeOutcome.Done;
        }), cancellationToken);

    /// <summary>Runs <paramref name="action"/> on an LDAP connection bound as <paramref name="admin"/> (S4U).</summary>
    private T AsAdmin<T>(DirectoryAccount admin, Func<LdapConnection, T> action)
    {
        using var identity = new WindowsIdentity(S4UName(admin));
        return WindowsIdentity.RunImpersonated(identity.AccessToken, () =>
        {
            using var connection = Open();
            return action(connection);
        });
    }

    private AdminChangeOutcome Change(DirectoryAccount admin, Guid user, string action, bool isPasswordChange, Func<LdapConnection, AdminChangeOutcome> change)
    {
        try
        {
            return AsAdmin(admin, change);
        }
        catch (DirectoryOperationException ex)
        {
            var code = ex.Response?.ResultCode;
            LogAdminChangeFailed(_logger, admin.SamAccountName, action, user, code?.ToString() ?? "unknown", ex.Response?.ErrorMessage ?? ex.Message);
            return code switch
            {
                ResultCode.InsufficientAccessRights => AdminChangeOutcome.AccessDenied,
                ResultCode.NoSuchObject => AdminChangeOutcome.NotFound,
                ResultCode.ConstraintViolation when isPasswordChange => AdminChangeOutcome.PasswordRejected,
                _ => AdminChangeOutcome.Failed,
            };
        }
        catch (LdapException ex)
        {
            LogAdminChangeFailed(_logger, admin.SamAccountName, action, user, ex.ErrorCode.ToString(CultureInfo.InvariantCulture), ex.Message);
            return AdminChangeOutcome.Failed;
        }
    }

    /// <summary>The admin group's SID, looked up as the broker. The group comes from the broker policy, not from the portal.</summary>
    private SecurityIdentifier? FindGroupSid(string group)
    {
        using var connection = Open();
        var isDn = group.Contains('=', StringComparison.Ordinal) && group.Contains(',', StringComparison.Ordinal);
        var request = isDn
            ? new SearchRequest(group, "(objectCategory=group)", SearchScope.Base, "objectSid")
            : new SearchRequest(_baseDn.Value, $"(&(objectCategory=group)(sAMAccountName={LdapFilter.Escape(group)}))", SearchScope.Subtree, "objectSid");
        try
        {
            var response = (SearchResponse)connection.SendRequest(request);
            return response.Entries.Count == 1 && Bytes(response.Entries[0], "objectSid") is { } sid ? new SecurityIdentifier(sid, 0) : null;
        }
        catch (DirectoryOperationException ex) when (ex.Response?.ResultCode is ResultCode.NoSuchObject or ResultCode.InvalidDNSyntax)
        {
            return null;
        }
    }

    private string S4UName(DirectoryAccount account) => $"{account.SamAccountName}@{_dnsDomain}";

    private static string GuidDn(Guid id) => $"<GUID={id:D}>";

    private static DirectoryAttributeModification Replace(string name, string value)
    {
        var modification = new DirectoryAttributeModification { Name = name, Operation = DirectoryAttributeOperation.Replace };
        modification.Add(value);
        return modification;
    }

    private AdminUserSummary ToAdminSummary(SearchResultEntry entry)
    {
        var account = ToAccount(entry);
        var guid = new Guid(Bytes(entry, "objectGUID") ?? throw new InvalidOperationException("User has no objectGUID."));
        // The computed flag knows about the lockout duration; lockoutTime alone stays set after a lockout has timed out.
        var lockedOut = int.TryParse(Text(entry, "msDS-User-Account-Control-Computed"), CultureInfo.InvariantCulture, out var computed)
            ? (computed & LockedOutFlag) != 0
            : FileTime(Text(entry, "lockoutTime")) is not null;
        return new AdminUserSummary(
            guid,
            account.Sid,
            account.DisplayName,
            account.SamAccountName,
            account.UserPrincipalName,
            Text(entry, "mail"),
            AdminDirectoryText.ContainerPath(entry.DistinguishedName),
            account.IsEnabled,
            lockedOut,
            Text(entry, "adminCount") == "1");
    }

    private AdminUserDetails ToAdminDetails(SearchResultEntry entry)
    {
        var summary = ToAdminSummary(entry);
        var flags = int.TryParse(Text(entry, "userAccountControl"), CultureInfo.InvariantCulture, out var value) ? value : 0;
        var pwdLastSet = Text(entry, "pwdLastSet");
        var computedExpiry = Text(entry, "msDS-UserPasswordExpiryTimeComputed");
        var mustChange = pwdLastSet == "0";
        var neverExpires = !mustChange && ((flags & DontExpirePassword) != 0 || computedExpiry == long.MaxValue.ToString(CultureInfo.InvariantCulture));
        return new AdminUserDetails(
            summary,
            entry.DistinguishedName,
            Text(entry, "givenName"),
            Text(entry, "sn"),
            Text(entry, "initials"),
            Text(entry, "description"),
            Text(entry, "title"),
            Text(entry, "department"),
            Text(entry, "company"),
            Text(entry, "physicalDeliveryOfficeName"),
            Text(entry, "telephoneNumber"),
            Text(entry, "mobile"),
            [.. Texts(entry, "memberOf")
                .Select(dn => new AdminGroupMembership(DistinguishedNames.FirstValue(dn), dn))
                .OrderBy(group => group.Name, StringComparer.CurrentCultureIgnoreCase)],
            FileTime(pwdLastSet),
            neverExpires ? null : FileTime(computedExpiry),
            neverExpires,
            mustChange,
            summary.LockedOut ? FileTime(Text(entry, "lockoutTime")) : null,
            FileTime(Text(entry, "lastLogonTimestamp")),
            GeneralizedTime(Text(entry, "whenCreated")),
            IsCritical: false);
    }

    private static DateTimeOffset? GeneralizedTime(string? value) =>
        DateTimeOffset.TryParseExact(value, "yyyyMMddHHmmss.f'Z'", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var time)
            ? time
            : null;

    [LoggerMessage(EventId = 7005, Level = LogLevel.Warning, Message = "Active Directory refused {Action} on user {User} for admin {Admin}: {Result} ({Detail}).")]
    private static partial void LogAdminChangeFailed(ILogger logger, string admin, string action, Guid user, string result, string detail);

    [LoggerMessage(EventId = 7006, Level = LogLevel.Warning, Message = "The admin group '{Group}' from the broker policy wasn't found, so nobody can use the directory admin console.")]
    private static partial void LogAdminGroupMissing(ILogger logger, string group);
}
