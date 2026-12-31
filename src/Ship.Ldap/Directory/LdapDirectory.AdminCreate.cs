using System.Globalization;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminCreate;
using Ship.Broker.Core.DirectoryText;
using Ship.Core.Directory;
using Ship.Ldap.Client;
using Ship.Ldap.Filters;

namespace Ship.Ldap.Directory;

// Creating objects, where this directory connection offers it (LdapDirectory.AdminObjects.cs). The Windows broker writes as the
// admin; here the service account does, so everything that writes (the add, the password, the final flags, the undo) is only
// done inside DirectLdap:AdminOus. What is created and with which values is decided by the broker core.
internal sealed partial class LdapDirectory : IAdminCreateDirectory
{
    bool IAdminCreateDirectory.IsAvailable => _objects;

    public Task<IReadOnlyList<string>> UpnSuffixesAsync(CancellationToken cancellationToken)
    {
        RequireObjects();
        return AsServiceAccount<IReadOnlyList<string>>(async session =>
        {
            var forest = await ForestUpnSuffixesAsync(session, cancellationToken);
            return [.. new[] { _dnsDomain }.Concat(forest).Where(suffix => !string.IsNullOrWhiteSpace(suffix)).Distinct(StringComparer.OrdinalIgnoreCase)];
        }, cancellationToken);
    }

    public Task<IReadOnlyList<AdminEntry>> FindAsync(DirectoryAccount admin, AdminLookup lookup, IReadOnlyCollection<string> attributes, CancellationToken cancellationToken)
    {
        RequireObjects();
        return AsServiceAccount<IReadOnlyList<AdminEntry>>(async session =>
        {
            var wanted = Requested(attributes);
            IReadOnlyList<LdapEntry> found;
            try
            {
                found = lookup.DistinguishedName is { } dn
                    ? await SearchLinkedAsync(session, dn, LdapScope.Base, "(objectClass=*)", wanted, 1, cancellationToken)
                    : await SearchLinkedAsync(session, BaseDn, LdapScope.Subtree, $"(sAMAccountName={LdapFilter.Escape(lookup.SamAccountName ?? string.Empty)})", wanted, 2, cancellationToken);
            }
            catch (LdapResultException ex) when (ex.ResultCode is LdapResultCodes.NoSuchObject or LdapResultCodes.Referral or LdapResultCodes.InvalidDnSyntax)
            {
                return [];
            }

            return [.. found.Where(entry => !IsServiceAccount(entry)).Select(entry => ToAdminEntry(entry, AdminObjects.MaxValues))];
        }, cancellationToken);
    }

    // As the Windows broker checks them: the service account's own names count as taken too.
    public Task<IReadOnlySet<AdminNameField>> FindNameClashesAsync(AdminNameQuery query, CancellationToken cancellationToken)
    {
        RequireObjects();
        return AsServiceAccount<IReadOnlySet<AdminNameField>>(async session =>
        {
            async Task<bool> AnyAsync(string baseDn, LdapScope scope, string filter)
            {
                try
                {
                    return (await session.SearchAsync(baseDn, scope, filter, ["objectGUID"], 1, cancellationToken)).Count > 0;
                }
                catch (LdapResultException ex) when (ex.ResultCode == LdapResultCodes.NoSuchObject)
                {
                    return false;
                }
            }

            var clashes = new HashSet<AdminNameField>();
            if (query.Parent is { } parent && query.Name is { } name && await AnyAsync(parent, LdapScope.OneLevel, $"(name={LdapFilter.Escape(name)})"))
            {
                clashes.Add(AdminNameField.Name);
            }

            // Every account also signs in as sam@<a suffix the directory knows as its own>.
            string[] suffixes = query.SignsIn
                ? [_dnsDomain, .. await ForestUpnSuffixesAsync(session, cancellationToken)]
                : [];
            if (query.SamAccountName is { } sam)
            {
                var escaped = LdapFilter.Escape(sam);
                var terms = $"(sAMAccountName={escaped})" + string.Concat(suffixes.Select(suffix => $"(userPrincipalName={escaped}@{LdapFilter.Escape(suffix)})"));
                if (await AnyAsync(BaseDn, LdapScope.Subtree, $"(|{terms})"))
                {
                    clashes.Add(AdminNameField.SamAccountName);
                }
            }

            if (query.UserPrincipalName is { } upn)
            {
                var terms = $"(userPrincipalName={LdapFilter.Escape(upn)})";
                var at = upn.LastIndexOf('@');
                if (at > 0 && suffixes.Contains(upn[(at + 1)..], StringComparer.OrdinalIgnoreCase))
                {
                    terms += $"(sAMAccountName={LdapFilter.Escape(upn[..at])})";
                }

                if (await AnyAsync(BaseDn, LdapScope.Subtree, $"(|{terms})"))
                {
                    clashes.Add(AdminNameField.UserPrincipalName);
                }
            }

            if (query.Mail is { } mail)
            {
                var escaped = LdapFilter.Escape(mail);
                if (await AnyAsync(BaseDn, LdapScope.Subtree, $"(|(mail={escaped})(proxyAddresses=smtp:{escaped}))"))
                {
                    clashes.Add(AdminNameField.Mail);
                }
            }

            return clashes;
        }, cancellationToken);
    }

    public Task<AdminAddResult> AddAsync(DirectoryAccount admin, AdminNewEntry entry, CancellationToken cancellationToken)
    {
        RequireObjects();
        return AsServiceAccount(async session =>
        {
            if (!MayChange(entry.DistinguishedName))
            {
                LogOutsideAdminOus(_logger, admin.SamAccountName, "create", entry.DistinguishedName);
                return new AdminAddResult(AdminAddOutcome.AccessDenied);
            }

            List<LdapModification> attributes = [LdapModification.Add("objectClass", entry.ObjectClass)];
            attributes.AddRange(entry.Attributes.Select(attribute => LdapModification.Add(attribute.Key, [.. attribute.Value])));
            try
            {
                await session.AddAsync(entry.DistinguishedName, attributes, cancellationToken);
            }
            catch (LdapResultException ex)
            {
                LogCreateRefused(_logger, admin.SamAccountName, "creating", entry.DistinguishedName, ex.ResultCode.ToString(CultureInfo.InvariantCulture), ex.DiagnosticMessage);
                return new AdminAddResult(ex.ResultCode switch
                {
                    LdapResultCodes.EntryAlreadyExists => AdminAddOutcome.AlreadyExists,
                    LdapResultCodes.InsufficientAccessRights => AdminAddOutcome.AccessDenied,
                    LdapResultCodes.NoSuchObject => AdminAddOutcome.ParentNotFound,
                    LdapResultCodes.ConstraintViolation or LdapResultCodes.ObjectClassViolation or LdapResultCodes.UnwillingToPerform or LdapResultCodes.InvalidAttributeSyntax
                        or LdapResultCodes.UndefinedAttributeType or LdapResultCodes.InvalidDnSyntax => AdminAddOutcome.ValueRejected,
                    _ => AdminAddOutcome.Failed,
                });
            }

            // Created. The objectGUID is how the core names it from here on (password, flags, undo).
            try
            {
                return await ReadAsync(session, entry.DistinguishedName, "(objectClass=*)", ["objectGUID"], cancellationToken) is { } created && TryReadId(created) is { } id
                    ? new AdminAddResult(AdminAddOutcome.Created, id)
                    : new AdminAddResult(AdminAddOutcome.Created);
            }
            catch (LdapResultException)
            {
                return new AdminAddResult(AdminAddOutcome.Created);
            }
        }, cancellationToken);
    }

    public Task<AdminChangeOutcome> SetPasswordAsync(DirectoryAccount admin, Guid target, string password, CancellationToken cancellationToken) =>
        ChangeCreatedAsync(admin, target, "setting the first password of", async (session, dn) =>
        {
            try
            {
                await SetPasswordAsync(session, dn, password, hints: null, cancellationToken);
                return AdminChangeOutcome.Done;
            }
            catch (LdapResultException ex) when (
                ex.ResultCode is LdapResultCodes.UnwillingToPerform or LdapResultCodes.ConstraintViolation && ex.Mentions(ErrorPasswordRestriction))
            {
                return AdminChangeOutcome.PasswordRejected;
            }
        }, cancellationToken);

    public Task<AdminChangeOutcome> FinishUserAsync(DirectoryAccount admin, Guid target, int currentFlags, int newFlags, bool mustChangePassword, CancellationToken cancellationToken) =>
        ChangeCreatedAsync(admin, target, "finishing", async (session, dn) =>
        {
            var changes = new List<LdapModification>();
            if (currentFlags != newFlags)
            {
                // The exact value written at creation is removed and the new one added in one modify, so a change made
                // meanwhile is refused (noSuchAttribute) instead of overwritten.
                changes.Add(LdapModification.Delete("userAccountControl", currentFlags.ToString(CultureInfo.InvariantCulture)));
                changes.Add(LdapModification.Add("userAccountControl", newFlags.ToString(CultureInfo.InvariantCulture)));
            }

            if (mustChangePassword)
            {
                changes.Add(LdapModification.Replace("pwdLastSet", "0"));
            }

            if (changes.Count > 0)
            {
                await session.ModifyAsync(dn, changes, null, cancellationToken);
            }

            return AdminChangeOutcome.Done;
        }, cancellationToken);

    // Writing permissions isn't offered (the broker core doesn't ask on a limited connection).
    public Task<AdminChangeOutcome> ProtectFromDeletionAsync(DirectoryAccount admin, Guid target, CancellationToken cancellationToken) =>
        Task.FromResult(AdminChangeOutcome.Unsupported);

    public Task<AdminChangeOutcome> DenyChildDeletionAsync(DirectoryAccount admin, Guid parent, CancellationToken cancellationToken) =>
        Task.FromResult(AdminChangeOutcome.Unsupported);

    // Only the undo of a creation that didn't finish comes here (the console's delete is IAdminLifecycleDirectory's).
    public Task<AdminChangeOutcome> DeleteAsync(DirectoryAccount admin, Guid target, CancellationToken cancellationToken) =>
        ChangeCreatedAsync(admin, target, "removing the unfinished", async (session, dn) =>
        {
            await session.DeleteAsync(dn, cancellationToken);
            return AdminChangeOutcome.Done;
        }, cancellationToken);

    /// <summary>A step on an object just created, by objectGUID and only inside DirectLdap:AdminOus, with refusals mapped and logged (event 7252).</summary>
    private async Task<AdminChangeOutcome> ChangeCreatedAsync(
        DirectoryAccount admin, Guid target, string action, Func<ILdapSession, string, Task<AdminChangeOutcome>> step, CancellationToken cancellationToken)
    {
        RequireObjects();
        try
        {
            return await AsServiceAccount(async session =>
            {
                var found = await session.SearchAsync(BaseDn, LdapScope.Subtree, IdFilter(target), ["1.1"], 2, cancellationToken);
                if (found.Count != 1)
                {
                    return AdminChangeOutcome.NotFound;
                }

                if (!MayChange(found[0].DistinguishedName))
                {
                    LogOutsideAdminOus(_logger, admin.SamAccountName, action, found[0].DistinguishedName);
                    return AdminChangeOutcome.AccessDenied;
                }

                return await step(session, found[0].DistinguishedName);
            }, cancellationToken);
        }
        catch (LdapResultException ex)
        {
            LogCreateRefused(_logger, admin.SamAccountName, action, target.ToString("D"), ex.ResultCode.ToString(CultureInfo.InvariantCulture), ex.DiagnosticMessage);
            return ex.ResultCode switch
            {
                LdapResultCodes.InsufficientAccessRights => AdminChangeOutcome.AccessDenied,
                LdapResultCodes.NoSuchObject => AdminChangeOutcome.NotFound,
                LdapResultCodes.NoSuchAttribute or LdapResultCodes.AttributeOrValueExists => AdminChangeOutcome.Conflict,
                _ => AdminChangeOutcome.Failed,
            };
        }
    }

    [LoggerMessage(EventId = 7252, Level = LogLevel.Warning, Message = "The directory refused {Action} {Target} for admin {Admin}: {Result} ({Reason}).")]
    private static partial void LogCreateRefused(ILogger logger, string admin, string action, string target, string result, string reason);
}
