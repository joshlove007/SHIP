using System.DirectoryServices.Protocols;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminCreate;
using Ship.Broker.Core.DirectoryText;

namespace Ship.Broker;

// Creating users, groups, OUs, contacts and computers from the admin console. Everything is written as the signed-in admin
// (S4U), so Active Directory's own permissions decide where each admin may create what. Only the uniqueness check and the
// forest's UPN suffixes are read with the broker's rights. What is created, where, and with which values is decided in
// Ship.Broker.Core (AdminCreateOperation, AdminNewObjects); this file only writes it.
internal sealed partial class ActiveDirectory : IAdminCreateDirectory
{
    // ADS_RIGHT_DS_DELETE_CHILD: what ADUC denies Everyone on the parent of a protected object.
    private const int DeleteChild = 0x2;

    public Task<IReadOnlyList<string>> UpnSuffixesAsync(CancellationToken cancellationToken) =>
        Task.Run<IReadOnlyList<string>>(() =>
        {
            var forest = AsBroker(ReadForestUpnSuffixes);
            return [.. new[] { _dnsDomain }.Concat(forest).Where(suffix => !string.IsNullOrWhiteSpace(suffix)).Distinct(StringComparer.OrdinalIgnoreCase)];
        }, cancellationToken);

    public Task<IReadOnlyList<AdminEntry>> FindAsync(DirectoryAccount admin, AdminLookup lookup, IReadOnlyCollection<string> attributes, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser<IReadOnlyList<AdminEntry>>(admin, connection =>
        {
            var request = lookup.DistinguishedName is { } dn
                ? new SearchRequest(dn, "(objectClass=*)", SearchScope.Base, Requested(attributes))
                : new SearchRequest(_baseDn.Value, $"(sAMAccountName={LdapFilter.Escape(lookup.SamAccountName ?? string.Empty)})", SearchScope.Subtree, Requested(attributes));
            request.Controls.Add(new ExtendedDNControl(ExtendedDNFlag.StandardString));
            try
            {
                var response = (SearchResponse)connection.SendRequest(request);
                return [.. response.Entries.Cast<SearchResultEntry>().Select(entry => ToAdminEntry(connection, entry, AdminObjects.MaxValues, followRanges: false))];
            }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode is ResultCode.NoSuchObject or ResultCode.Referral or ResultCode.InvalidDNSyntax)
            {
                return [];
            }
        }), cancellationToken);

    public Task<IReadOnlySet<AdminNameField>> FindNameClashesAsync(AdminNameQuery query, CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker<IReadOnlySet<AdminNameField>>(connection =>
        {
            var clashes = new HashSet<AdminNameField>();
            if (query.Parent is { } parent && query.Name is { } name && AnyChild(connection, parent, name))
            {
                clashes.Add(AdminNameField.Name);
            }

            // As in registration: every account also signs in as sam@<a suffix the directory knows as its own>, so a new
            // sAMAccountName mustn't be another account's UPN at one of them, and a new UPN at one of them mustn't have
            // another account's sAMAccountName before the @.
            var suffixes = query.SignsIn ? UpnSuffixes(connection) : [];
            if (query.SamAccountName is { } sam)
            {
                var escaped = LdapFilter.Escape(sam);
                var terms = $"(sAMAccountName={escaped})" + string.Concat(suffixes.Select(suffix => $"(userPrincipalName={escaped}@{LdapFilter.Escape(suffix)})"));
                if (Any(connection, $"(|{terms})"))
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

                if (Any(connection, $"(|{terms})"))
                {
                    clashes.Add(AdminNameField.UserPrincipalName);
                }
            }

            if (query.Mail is { } mail)
            {
                var escaped = LdapFilter.Escape(mail);
                if (Any(connection, $"(|(mail={escaped})(proxyAddresses=smtp:{escaped}))"))
                {
                    clashes.Add(AdminNameField.Mail);
                }
            }

            return clashes;
        }), cancellationToken);

    public Task<AdminAddResult> AddAsync(DirectoryAccount admin, AdminNewEntry entry, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            var request = new AddRequest(entry.DistinguishedName, entry.ObjectClass);
            foreach (var (name, values) in entry.Attributes)
            {
                request.Attributes.Add(new DirectoryAttribute(name, [.. values.Cast<object>()]));
            }

            return AsUser(admin, connection =>
            {
                try
                {
                    connection.SendRequest(request);
                }
                catch (DirectoryOperationException ex)
                {
                    var code = ex.Response?.ResultCode;
                    var message = ex.Response?.ErrorMessage ?? ex.Message;
                    LogCreateRefused(_logger, admin.SamAccountName, "creating", entry.DistinguishedName, code?.ToString() ?? "unknown", message);
                    return new AdminAddResult(code switch
                    {
                        ResultCode.EntryAlreadyExists => AdminAddOutcome.AlreadyExists,
                        ResultCode.ConstraintViolation when message.Contains(ErrorUpnNotUnique, StringComparison.OrdinalIgnoreCase) => AdminAddOutcome.AlreadyExists,
                        ResultCode.InsufficientAccessRights => AdminAddOutcome.AccessDenied,
                        ResultCode.NoSuchObject => AdminAddOutcome.ParentNotFound,
                        ResultCode.ConstraintViolation or ResultCode.ObjectClassViolation or ResultCode.UnwillingToPerform or ResultCode.InvalidAttributeSyntax
                            or ResultCode.NamingViolation or ResultCode.UndefinedAttributeType or ResultCode.InvalidDNSyntax => AdminAddOutcome.ValueRejected,
                        _ => AdminAddOutcome.Failed,
                    });
                }

                // Created. The objectGUID is how the core names it from here on (password, flags, undo).
                try
                {
                    var response = (SearchResponse)connection.SendRequest(new SearchRequest(entry.DistinguishedName, "(objectClass=*)", SearchScope.Base, "objectGUID"));
                    return response.Entries.Count == 1 && Bytes(response.Entries[0], "objectGUID") is { Length: 16 } guid
                        ? new AdminAddResult(AdminAddOutcome.Created, new Guid(guid))
                        : new AdminAddResult(AdminAddOutcome.Created);
                }
                catch (Exception ex) when (ex is DirectoryOperationException or LdapException)
                {
                    return new AdminAddResult(AdminAddOutcome.Created);
                }
            });
        }, cancellationToken);

    public Task<AdminChangeOutcome> SetPasswordAsync(DirectoryAccount admin, Guid target, string password, CancellationToken cancellationToken) =>
        Task.Run(() => CreateStep(admin, target, "setting the first password of", connection =>
        {
            var value = UnicodePwd(password);
            try
            {
                connection.SendRequest(new ModifyRequest(GuidDn(target), DirectoryAttributeOperation.Replace, "unicodePwd", value));
                return AdminChangeOutcome.Done;
            }
            catch (DirectoryOperationException ex) when (
                ex.Response?.ResultCode is ResultCode.UnwillingToPerform or ResultCode.ConstraintViolation &&
                ex.Response.ErrorMessage?.Contains(ErrorPasswordRestriction, StringComparison.OrdinalIgnoreCase) == true)
            {
                return AdminChangeOutcome.PasswordRejected;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(value);
            }
        }), cancellationToken);

    public Task<AdminChangeOutcome> FinishUserAsync(DirectoryAccount admin, Guid target, int currentFlags, int newFlags, bool mustChangePassword, CancellationToken cancellationToken) =>
        Task.Run(() => CreateStep(admin, target, "finishing", connection =>
        {
            var request = new ModifyRequest(GuidDn(target));
            if (currentFlags != newFlags)
            {
                // The exact value written at creation is removed and the new one added in one modify, so a change made
                // meanwhile is refused (noSuchAttribute) instead of overwritten.
                request.Modifications.Add(new DirectoryAttributeModification { Name = "userAccountControl", Operation = DirectoryAttributeOperation.Delete });
                request.Modifications[^1].Add(currentFlags.ToString(System.Globalization.CultureInfo.InvariantCulture));
                request.Modifications.Add(new DirectoryAttributeModification { Name = "userAccountControl", Operation = DirectoryAttributeOperation.Add });
                request.Modifications[^1].Add(newFlags.ToString(System.Globalization.CultureInfo.InvariantCulture));
            }

            if (mustChangePassword)
            {
                request.Modifications.Add(Replace("pwdLastSet", "0"));
            }

            if (request.Modifications.Count > 0)
            {
                connection.SendRequest(request);
            }

            return AdminChangeOutcome.Done;
        }), cancellationToken);

    public Task<AdminChangeOutcome> ProtectFromDeletionAsync(DirectoryAccount admin, Guid target, CancellationToken cancellationToken) =>
        Task.Run(() => CreateStep(admin, target, "protecting from accidental deletion", connection => DenyEveryone(connection, target, DeleteAndDeleteTree)), cancellationToken);

    public Task<AdminChangeOutcome> DenyChildDeletionAsync(DirectoryAccount admin, Guid parent, CancellationToken cancellationToken) =>
        Task.Run(() => CreateStep(admin, parent, "denying Everyone deleting the children of", connection => DenyEveryone(connection, parent, DeleteChild)), cancellationToken);
    public Task<AdminChangeOutcome> DeleteAsync(DirectoryAccount admin, Guid target, CancellationToken cancellationToken) =>
        Task.Run(() => CreateStep(admin, target, "removing the unfinished", connection =>
        {
            connection.SendRequest(new DeleteRequest(GuidDn(target)));
            return AdminChangeOutcome.Done;
        }), cancellationToken);

    /// <summary>A step on an object just created, as the admin, with Active Directory's refusals mapped and logged (event 7252).</summary>
    private AdminChangeOutcome CreateStep(DirectoryAccount admin, Guid target, string action, Func<LdapConnection, AdminChangeOutcome> step)
    {
        try
        {
            return AsUser(admin, step);
        }
        catch (DirectoryOperationException ex)
        {
            var code = ex.Response?.ResultCode;
            LogCreateRefused(_logger, admin.SamAccountName, action, target.ToString("D"), code?.ToString() ?? "unknown", ex.Response?.ErrorMessage ?? ex.Message);
            return code switch
            {
                ResultCode.InsufficientAccessRights => AdminChangeOutcome.AccessDenied,
                ResultCode.NoSuchObject => AdminChangeOutcome.NotFound,
                ResultCode.NoSuchAttribute or ResultCode.AttributeOrValueExists => AdminChangeOutcome.Conflict,
                _ => AdminChangeOutcome.Failed,
            };
        }
    }

    /// <summary>
    /// Adds an entry denying Everyone <paramref name="rights"/> on the object, unless one already does. Only the DACL is read
    /// and written back, so the owner, group and audit entries stay as they are. Like ADUC, this reads the DACL and writes it
    /// back whole: a permission change someone else makes on the same object in between would be lost.
    /// </summary>
    private static AdminChangeOutcome DenyEveryone(LdapConnection connection, Guid target, int rights)
    {
        var read = new SearchRequest(GuidDn(target), "(objectClass=*)", SearchScope.Base, "nTSecurityDescriptor");
        read.Controls.Add(new SecurityDescriptorFlagControl(System.DirectoryServices.Protocols.SecurityMasks.Dacl));
        var response = (SearchResponse)connection.SendRequest(read);
        if (response.Entries.Count != 1 || Bytes(response.Entries[0], "nTSecurityDescriptor") is not { } bytes)
        {
            return AdminChangeOutcome.AccessDenied;
        }

        var everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        var descriptor = new RawSecurityDescriptor(bytes, 0);
        var dacl = descriptor.DiscretionaryAcl ?? new RawAcl(GenericAcl.AclRevisionDS, 1);
        if (dacl.OfType<CommonAce>().Any(ace => ace.AceQualifier == AceQualifier.AccessDenied && ace.SecurityIdentifier == everyone &&
                !ace.IsInherited && (ace.AceFlags & AceFlags.InheritOnly) == 0 && (ace.AccessMask & rights) == rights))
        {
            return AdminChangeOutcome.Done;
        }

        // An explicit deny goes first, where Windows keeps them.
        dacl.InsertAce(0, new CommonAce(AceFlags.None, AceQualifier.AccessDenied, rights, everyone, false, null));
        descriptor.DiscretionaryAcl = dacl;
        descriptor.SetFlags(descriptor.ControlFlags | ControlFlags.DiscretionaryAclPresent);
        var updated = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(updated, 0);
        var write = new ModifyRequest(GuidDn(target), DirectoryAttributeOperation.Replace, "nTSecurityDescriptor", updated);
        write.Controls.Add(new SecurityDescriptorFlagControl(System.DirectoryServices.Protocols.SecurityMasks.Dacl));
        connection.SendRequest(write);
        return AdminChangeOutcome.Done;
    }

    /// <summary>Whether a child of <paramref name="parent"/> already has this name, whatever its naming attribute (cn, ou, ...).</summary>
    private static bool AnyChild(LdapConnection connection, string parent, string name)
    {
        try
        {
            var request = new SearchRequest(parent, $"(name={LdapFilter.Escape(name)})", SearchScope.OneLevel, "objectGUID") { SizeLimit = 1 };
            return ((SearchResponse)connection.SendRequest(request)).Entries.Count > 0;
        }
        catch (DirectoryOperationException ex) when (ex.Response?.ResultCode == ResultCode.SizeLimitExceeded)
        {
            return true;
        }
        catch (DirectoryOperationException ex) when (ex.Response?.ResultCode == ResultCode.NoSuchObject)
        {
            return false;
        }
    }

    private bool Any(LdapConnection connection, string filter)
    {
        var request = new SearchRequest(_baseDn.Value, filter, SearchScope.Subtree, "objectGUID") { SizeLimit = 1 };
        try
        {
            return ((SearchResponse)connection.SendRequest(request)).Entries.Count > 0;
        }
        catch (DirectoryOperationException ex) when (ex.Response?.ResultCode == ResultCode.SizeLimitExceeded)
        {
            return true;
        }
    }

    [LoggerMessage(EventId = 7252, Level = LogLevel.Warning, Message = "Active Directory refused {Action} {Target} for admin {Admin}: {Result} ({Reason}).")]
    private static partial void LogCreateRefused(ILogger logger, string admin, string action, string target, string result, string reason);
}
