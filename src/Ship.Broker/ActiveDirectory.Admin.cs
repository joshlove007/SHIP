using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Principal;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.DirectoryText;
using Ship.Channel;

namespace Ship.Broker;

// The directory admin console. Only the admin group lookup runs as the broker; every read and change runs as the signed-in
// admin (S4U), so Active Directory's own permissions decide what each admin can see and do. Targets are always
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
            using var identity = S4UIdentity(account);
            return identity.Groups?.Contains(groupSid) == true;
        }, cancellationToken);

    public Task<bool?> IsSidInGroupAsync(string sid, string group, CancellationToken cancellationToken) =>
        Task.Run<bool?>(() =>
        {
            if (NormalizeSid(sid) is not { } normalized || FindGroupSid(group) is not { } groupSid)
            {
                return null;
            }

            // tokenGroups is computed by the DC, for disabled accounts and computers too; only a base read gives it.
            return AsBroker<bool?>(connection =>
            {
                var response = (SearchResponse)connection.SendRequest(new SearchRequest($"<SID={normalized}>", "(objectClass=*)", SearchScope.Base, "tokenGroups"));
                return response.Entries.Count == 1 && response.Entries[0].Attributes.Contains("tokenGroups")
                    ? response.Entries[0].Attributes["tokenGroups"].GetValues(typeof(byte[])).Cast<byte[]>().Any(bytes => new SecurityIdentifier(bytes, 0) == groupSid)
                    : null;
            });
        }, cancellationToken);

    public Task<AdminUserSearchResult> SearchUsersAsync(DirectoryAccount admin, AdminUserSearch search, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser(admin, connection =>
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
        Task.Run(() => AsUser(admin, connection =>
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

    public Task<IReadOnlyList<AdminUserDetails>> GetUsersAsync(DirectoryAccount reader, IReadOnlyList<Guid> ids, CancellationToken cancellationToken) =>
        Task.Run<IReadOnlyList<AdminUserDetails>>(() =>
        {
            ArgumentNullException.ThrowIfNull(ids);
            var wanted = ids.Where(id => id != Guid.Empty).Distinct().ToList();
            if (wanted.Count == 0)
            {
                return [];
            }

            // One search for the whole batch: an OR of objectGUID equality matches, each GUID as its escaped bytes.
            var anyOf = string.Concat(wanted.Select(id => $"(objectGUID={string.Concat(id.ToByteArray().Select(b => $"\\{b:x2}"))})"));
            return AsUser<IReadOnlyList<AdminUserDetails>>(reader, connection =>
            {
                var request = new SearchRequest(_baseDn.Value, $"(&{AdminDirectoryText.AllUsersFilter}(|{anyOf}))", SearchScope.Subtree, AdminDetailAttributes)
                {
                    SizeLimit = wanted.Count,
                };
                var response = (SearchResponse)connection.SendRequest(request);
                return [.. response.Entries.Cast<SearchResultEntry>().Select(ToAdminDetails).Where(user => wanted.Contains(user.Summary.Id))];
            });
        }, cancellationToken);

    public Task<AdminChangeOutcome> ResetPasswordAsync(
        DirectoryAccount admin, Guid user, string newPassword, bool mustChangeAtNextSignIn, bool unlock, CancellationToken cancellationToken) =>
        Task.Run(() => Change(admin, user, "reset password", isPasswordChange: true, connection =>
        {
            // Windows ignores pwdLastSet = 0 when the password is set never to expire, so refuse rather than claim it worked.
            if (mustChangeAtNextSignIn)
            {
                var current = (SearchResponse)connection.SendRequest(new SearchRequest(GuidDn(user), "(objectClass=user)", SearchScope.Base, "userAccountControl"));
                // A userAccountControl that can't be read counts as "never expires": refused rather than claimed to work.
                if (current.Entries.Count == 1 && ((UserAccountControl(current.Entries[0]) ?? DontExpirePassword) & DontExpirePassword) != 0)
                {
                    return AdminChangeOutcome.MustChangeNotPossible;
                }
            }

            var value = UnicodePwd(newPassword);
            try
            {
                connection.SendRequest(new ModifyRequest(GuidDn(user), DirectoryAttributeOperation.Replace, "unicodePwd", value));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(value);
            }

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
            catch (LdapException ex)
            {
                // A timeout or lost connection here still leaves the new password in place, so this is a partial change.
                LogAdminChangeFailed(_logger, admin.SamAccountName, "must change / unlock after a password reset", user, ex.ErrorCode.ToString(CultureInfo.InvariantCulture), ex.Message);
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
            // Flip one bit without undoing a change someone else made meanwhile: delete the exact value read and add the new
            // one in a single modify, which AD applies atomically and refuses (noSuchAttribute) if the value has changed. Then
            // it's a conflict: the caller reads the user again and checks it (critical, protected) before trying again.
            var response = (SearchResponse)connection.SendRequest(new SearchRequest(GuidDn(user), AdminDirectoryText.AllUsersFilter, SearchScope.Base, "userAccountControl"));
            if (response.Entries.Count != 1 || !int.TryParse(Text(response.Entries[0], "userAccountControl"), CultureInfo.InvariantCulture, out var flags))
            {
                return AdminChangeOutcome.NotFound;
            }

            var updated = enabled ? flags & ~AccountDisabled : flags | AccountDisabled;
            if (updated == flags)
            {
                return AdminChangeOutcome.Done;
            }

            var swap = new ModifyRequest(GuidDn(user));
            swap.Modifications.Add(new DirectoryAttributeModification { Name = "userAccountControl", Operation = DirectoryAttributeOperation.Delete });
            swap.Modifications[0].Add(flags.ToString(CultureInfo.InvariantCulture));
            swap.Modifications.Add(new DirectoryAttributeModification { Name = "userAccountControl", Operation = DirectoryAttributeOperation.Add });
            swap.Modifications[1].Add(updated.ToString(CultureInfo.InvariantCulture));
            try
            {
                connection.SendRequest(swap);
                return AdminChangeOutcome.Done;
            }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode == ResultCode.NoSuchAttribute)
            {
                return AdminChangeOutcome.Conflict;
            }
        }), cancellationToken);


    private AdminChangeOutcome Change(DirectoryAccount admin, Guid user, string action, bool isPasswordChange, Func<LdapConnection, AdminChangeOutcome> change)
    {
        try
        {
            return AsUser(admin, change);
        }
        catch (DirectoryOperationException ex)
        {
            var code = ex.Response?.ResultCode;
            LogAdminChangeFailed(_logger, admin.SamAccountName, action, user, code?.ToString() ?? "unknown", ex.Response?.ErrorMessage ?? ex.Message);
            return code switch
            {
                ResultCode.InsufficientAccessRights => AdminChangeOutcome.AccessDenied,
                ResultCode.NoSuchObject => AdminChangeOutcome.NotFound,
                // AD reports a password that breaks the domain's rules as either, with 0000052D in the message.
                ResultCode.ConstraintViolation when isPasswordChange => AdminChangeOutcome.PasswordRejected,
                ResultCode.UnwillingToPerform when isPasswordChange && (ex.Response?.ErrorMessage?.Contains("0000052D", StringComparison.OrdinalIgnoreCase) ?? false)
                    => AdminChangeOutcome.PasswordRejected,
                _ => AdminChangeOutcome.Failed,
            };
        }
        catch (LdapException ex)
        {
            LogAdminChangeFailed(_logger, admin.SamAccountName, action, user, ex.ErrorCode.ToString(CultureInfo.InvariantCulture), ex.Message);
            return AdminChangeOutcome.Failed;
        }
    }

    /// <summary>A group's SID (the admin group, or one a recovery profile names), looked up as the broker. Groups come from the broker policy, not from the portal.</summary>
    private SecurityIdentifier? FindGroupSid(string group) => AsBroker(connection =>
    {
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
    });

    private static string GuidDn(Guid id) => $"<GUID={id:D}>";


    // The computed flag knows about the lockout duration; lockoutTime alone stays set after a lockout has timed out.
    private static bool IsLockedOut(SearchResultEntry entry) =>
        AccountAttributeText.ComputedFlags(Text(entry, "msDS-User-Account-Control-Computed")) is { } computed
            ? (computed & LockedOutFlag) != 0
            : AccountAttributeText.LockoutTimeSaysLocked(Text(entry, "lockoutTime"));

    private AdminUserSummary ToAdminSummary(SearchResultEntry entry)
    {
        var account = ToAccount(entry);
        var guid = new Guid(Bytes(entry, "objectGUID") ?? throw new InvalidOperationException("User has no objectGUID."));
        var lockedOut = IsLockedOut(entry);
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
            AccountAttributeText.IsProtected(Text(entry, "adminCount")));
    }

    private AdminUserDetails ToAdminDetails(SearchResultEntry entry)
    {
        var summary = ToAdminSummary(entry);
        var (mustChange, neverExpires) = PasswordState(entry);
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
            FileTime(Text(entry, "pwdLastSet")),
            neverExpires ? null : FileTime(Text(entry, "msDS-UserPasswordExpiryTimeComputed")),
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

    [LoggerMessage(EventId = 7005, Level = LogLevel.Warning, Message = "Active Directory refused {Action} on user {User} for admin {Admin}: {Result} ({Reason}).")]
    private static partial void LogAdminChangeFailed(ILogger logger, string admin, string action, Guid user, string result, string reason);

    [LoggerMessage(EventId = 7006, Level = LogLevel.Warning, Message = "The admin group '{Group}' from the broker policy wasn't found, so nobody can use the directory admin console.")]
    private static partial void LogAdminGroupMissing(ILogger logger, string group);
}
