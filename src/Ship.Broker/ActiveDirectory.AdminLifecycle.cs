using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Security.AccessControl;
using System.Security.Principal;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminLifecycle;
using Ship.Broker.Core.DirectoryText;

namespace Ship.Broker;

// Copying users and renaming, moving and deleting objects. Changes run as the signed-in admin (S4U), so Active Directory's
// own permissions decide. The name check, the UPN suffixes and what's inside an object are read as the broker, so a name in
// use, or an object inside an OU, that the admin can't see still counts. Targets are named by objectGUID; the containers and
// DNs passed in were read as the admin by the broker core, never taken from the portal.
internal sealed partial class ActiveDirectory : IAdminLifecycleDirectory
{
    // Windows error code inside the LDAP message when a UPN is already in use (Windows Server 2012 R2 and later).
    private const string ErrorUpnInUse = "000021C8";

    public Task<IReadOnlyList<string>> UpnSuffixesAsync(CancellationToken cancellationToken) =>
        Task.Run(() => (IReadOnlyList<string>)UpnSuffixes(connection: null), cancellationToken);

    public Task<bool> IsNameTakenAsync(AdminNameCheck check, CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection =>
        {
            // As registration checks: any object holding the name, and every account that answers to it at sign-in
            // (sam@suffix for each known suffix, and the part before a known suffix as a sAMAccountName).
            var suffixes = UpnSuffixes(connection);
            var terms = new List<string>();
            if (check.SamAccountName is { } sam)
            {
                var escaped = LdapFilter.Escape(sam);
                terms.Add($"(sAMAccountName={escaped})");
                terms.AddRange(suffixes.Select(suffix => $"(userPrincipalName={escaped}@{LdapFilter.Escape(suffix)})"));
            }

            if (check.UserPrincipalName is { } upn)
            {
                terms.Add($"(userPrincipalName={LdapFilter.Escape(upn)})");
                var at = upn.LastIndexOf('@');
                if (at > 0 && suffixes.Contains(upn[(at + 1)..], StringComparer.OrdinalIgnoreCase))
                {
                    terms.Add($"(sAMAccountName={LdapFilter.Escape(upn[..at])})");
                }
            }

            if (terms.Count == 0)
            {
                return false;
            }

            var filter = $"(|{string.Concat(terms)})";
            if (check.Except is { } except)
            {
                filter = $"(&{filter}(!{AdminObjectText.GuidFilter([except])}))";
            }

            // Two objects can match (one has the name, another the sign-in name); AD then stops at the size limit with an error.
            try
            {
                var response = (SearchResponse)connection.SendRequest(new SearchRequest(_baseDn.Value, filter, SearchScope.Subtree, "objectGUID") { SizeLimit = 1 });
                return response.Entries.Count > 0;
            }
            catch (DirectoryOperationException ex) when (ex.Response is SearchResponse { ResultCode: ResultCode.SizeLimitExceeded })
            {
                return true;
            }
        }), cancellationToken);

    public Task<AdminCreateResult> CreateUserAsync(
        DirectoryAccount admin, string containerDn, string rdn, IReadOnlyList<AdminModification> attributes, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            var dn = $"{rdn},{containerDn}";
            var names = string.Join(", ", attributes.Select(attribute => attribute.Name));
            try
            {
                return AsUser(admin, connection =>
                {
                    var request = new AddRequest(dn);
                    foreach (var attribute in attributes.Where(attribute => attribute.Add.Count > 0))
                    {
                        var values = new DirectoryAttribute { Name = attribute.Name };
                        foreach (var value in attribute.Add)
                        {
                            values.Add(value);
                        }

                        request.Attributes.Add(values);
                    }

                    connection.SendRequest(request);
                    var created = (SearchResponse)connection.SendRequest(new SearchRequest(dn, "(objectClass=*)", SearchScope.Base, "objectGUID"));
                    return created.Entries.Count == 1 && Bytes(created.Entries[0], "objectGUID") is { Length: 16 } guid
                        ? new AdminCreateResult(AdminChangeOutcome.Done, new Guid(guid))
                        : throw new InvalidOperationException("The new user was created but its objectGUID couldn't be read.");
                });
            }
            catch (DirectoryOperationException ex)
            {
                var code = ex.Response?.ResultCode;
                LogLifecycleChangeFailed(_logger, admin.SamAccountName, $"create ({names})", dn, code?.ToString() ?? "unknown", ex.Response?.ErrorMessage ?? ex.Message);
                return new AdminCreateResult(code switch
                {
                    ResultCode.EntryAlreadyExists => AdminChangeOutcome.NameTaken,
                    ResultCode.ConstraintViolation when ex.Response?.ErrorMessage?.Contains(ErrorUpnInUse, StringComparison.OrdinalIgnoreCase) == true => AdminChangeOutcome.NameTaken,
                    _ => Outcome(code),
                }, null);
            }
            catch (LdapException ex)
            {
                LogLifecycleChangeFailed(_logger, admin.SamAccountName, $"create ({names})", dn, ex.ErrorCode.ToString(CultureInfo.InvariantCulture), ex.Message);
                return new AdminCreateResult(AdminChangeOutcome.Failed, null);
            }
        }, cancellationToken);

    // The same as an admin's password reset (as the admin, refused with 0000052D when it breaks the domain's rules).
    public Task<AdminChangeOutcome> SetInitialPasswordAsync(DirectoryAccount admin, Guid user, string password, bool mustChange, CancellationToken cancellationToken) =>
        ResetPasswordAsync(admin, user, password, mustChange, unlock: false, cancellationToken);

    // The same atomic swap of userAccountControl as the Enable button.
    public Task<AdminChangeOutcome> EnableAsync(DirectoryAccount admin, Guid user, CancellationToken cancellationToken) =>
        SetEnabledAsync(admin, user, enabled: true, cancellationToken);

    public Task<AdminChangeOutcome> MoveAsync(DirectoryAccount admin, Guid target, string newRdn, string? newParentDn, CancellationToken cancellationToken) =>
        Task.Run(() => LifecycleChange(admin, newParentDn is null ? "rename" : "move", target, connection =>
        {
            // A null parent keeps the object where it is.
            connection.SendRequest(new ModifyDNRequest(GuidDn(target), newParentDn, newRdn) { DeleteOldRdn = true });
            return AdminChangeOutcome.Done;
        }), cancellationToken);

    public Task<AdminChangeOutcome> DeleteAsync(DirectoryAccount admin, Guid target, bool subtree, CancellationToken cancellationToken) =>
        Task.Run(() => LifecycleChange(admin, subtree ? "delete with what's inside" : "delete", target, connection =>
        {
            var request = new DeleteRequest(GuidDn(target));
            if (subtree)
            {
                request.Controls.Add(new TreeDeleteControl());
            }

            connection.SendRequest(request);
            return AdminChangeOutcome.Done;
        }), cancellationToken);

    // As the broker: Active Directory moves and tree-deletes everything inside an object, whatever the admin can see, so the
    // core checks all of it. Only the attributes the core asks for (never secrets) and the DACL are read.
    public Task<AdminSubtree> ReadSubtreeAsync(Guid root, string ldapFilter, IReadOnlyList<string> attributes, int maxEntries, CancellationToken cancellationToken) =>
        Task.Run(() => AsBroker(connection =>
        {
            var request = new SearchRequest(GuidDn(root), ldapFilter, SearchScope.Subtree, [.. Requested(attributes).Where(name => name != "1.1"), "nTSecurityDescriptor"]);
            request.Controls.Add(new ExtendedDNControl(ExtendedDNFlag.StandardString));
            request.Controls.Add(new SecurityDescriptorFlagControl(System.DirectoryServices.Protocols.SecurityMasks.Dacl));
            var paging = new PageResultRequestControl(Math.Min(SearchPageSize, maxEntries + 2));
            request.Controls.Add(paging);
            var found = new List<AdminSubtreeEntry>();
            try
            {
                while (true)
                {
                    var response = (SearchResponse)connection.SendRequest(request);
                    foreach (SearchResultEntry entry in response.Entries)
                    {
                        var read = ToAdminEntry(connection, entry, int.MaxValue, followRanges: false);
                        if (AdminObjects.Id(read) == root)
                        {
                            continue;
                        }

                        var isProtected = Bytes(entry, "nTSecurityDescriptor") is { } descriptor ? DeniesEveryoneDelete(new RawSecurityDescriptor(descriptor, 0)) : (bool?)null;
                        found.Add(new AdminSubtreeEntry(
                            new AdminEntry(read.DistinguishedName, read.Attributes.Where(pair => !pair.Key.Equals("nTSecurityDescriptor", StringComparison.OrdinalIgnoreCase))),
                            isProtected));
                    }

                    if (found.Count > maxEntries)
                    {
                        return new AdminSubtree([.. found.Take(maxEntries)], true);
                    }

                    if (response.Controls.OfType<PageResultResponseControl>().FirstOrDefault()?.Cookie is not { Length: > 0 } cookie)
                    {
                        return new AdminSubtree(found, false);
                    }

                    paging.Cookie = cookie;
                }
            }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode is ResultCode.NoSuchObject or ResultCode.Referral)
            {
                return new AdminSubtree([], false);
            }
        }), cancellationToken);

    public Task<AdminChangeOutcome> ClearDeletionProtectionAsync(DirectoryAccount admin, Guid target, CancellationToken cancellationToken) =>
        Task.Run(() => LifecycleChange(admin, "clear protection from accidental deletion", target, connection =>
        {
            var read = new SearchRequest(GuidDn(target), "(objectClass=*)", SearchScope.Base, "nTSecurityDescriptor");
            read.Controls.Add(new SecurityDescriptorFlagControl(System.DirectoryServices.Protocols.SecurityMasks.Dacl));
            var response = (SearchResponse)connection.SendRequest(read);
            if (response.Entries.Count != 1 || Bytes(response.Entries[0], "nTSecurityDescriptor") is not { } bytes)
            {
                return AdminChangeOutcome.AccessDenied;
            }

            var descriptor = new RawSecurityDescriptor(bytes, 0);
            if (descriptor.DiscretionaryAcl is not { } acl)
            {
                return AdminChangeOutcome.Done;
            }

            var changed = false;
            for (var i = acl.Count - 1; i >= 0; i--)
            {
                if (acl[i] is QualifiedAce ace && IsDeleteDenyForEveryone(ace) && !ace.IsInherited)
                {
                    ace.AccessMask &= ~DeleteAndDeleteTree;
                    if (ace.AccessMask == 0)
                    {
                        acl.RemoveAce(i);
                    }

                    changed = true;
                }
            }

            if (!changed)
            {
                return AdminChangeOutcome.Done;
            }

            var updated = new byte[descriptor.BinaryLength];
            descriptor.GetBinaryForm(updated, 0);
            // Only the DACL is written (the control), so the owner, group and auditing stay as they are.
            var write = new ModifyRequest(GuidDn(target), DirectoryAttributeOperation.Replace, "nTSecurityDescriptor", updated);
            write.Controls.Add(new SecurityDescriptorFlagControl(System.DirectoryServices.Protocols.SecurityMasks.Dacl));
            connection.SendRequest(write);
            return AdminChangeOutcome.Done;
        }), cancellationToken);

    public Task<bool?> IsRecycleBinEnabledAsync(DirectoryAccount admin, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser<bool?>(admin, connection =>
        {
            try
            {
                var root = (SearchResponse)connection.SendRequest(new SearchRequest(null, "(objectClass=*)", SearchScope.Base, "configurationNamingContext"));
                if (Text(root.Entries[0], "configurationNamingContext") is not { } configuration)
                {
                    return null;
                }

                var partitions = (SearchResponse)connection.SendRequest(new SearchRequest($"CN=Partitions,{configuration}", "(objectClass=*)", SearchScope.Base, "msDS-EnabledFeature"));
                return partitions.Entries.Count == 1
                    ? Texts(partitions.Entries[0], "msDS-EnabledFeature").Any(feature => feature.StartsWith("CN=Recycle Bin Feature,", StringComparison.OrdinalIgnoreCase))
                    : null;
            }
            catch (DirectoryOperationException)
            {
                return null;
            }
        }), cancellationToken);

    /// <summary>Whether the DACL holds ADUC's "Protect object from accidental deletion" entry: Everyone denied delete and delete subtree.</summary>
    private static bool DeniesEveryoneDelete(RawSecurityDescriptor descriptor) =>
        descriptor.DiscretionaryAcl?.OfType<QualifiedAce>().Any(ace => IsDeleteDenyForEveryone(ace) && (ace.AccessMask & DeleteAndDeleteTree) == DeleteAndDeleteTree) ?? false;

    private static bool IsDeleteDenyForEveryone(QualifiedAce ace) =>
        ace.AceQualifier == AceQualifier.AccessDenied && ace.SecurityIdentifier == new SecurityIdentifier(WellKnownSidType.WorldSid, null) &&
        (ace.AccessMask & DeleteAndDeleteTree) != 0 && !(ace is ObjectAce objectAce && objectAce.ObjectAceFlags.HasFlag(ObjectAceFlags.ObjectAceTypePresent));

    private AdminChangeOutcome LifecycleChange(DirectoryAccount admin, string action, Guid target, Func<LdapConnection, AdminChangeOutcome> change)
    {
        try
        {
            return AsUser(admin, change);
        }
        catch (DirectoryOperationException ex)
        {
            var code = ex.Response?.ResultCode;
            LogLifecycleChangeFailed(_logger, admin.SamAccountName, action, target.ToString("D"), code?.ToString() ?? "unknown", ex.Response?.ErrorMessage ?? ex.Message);
            return code switch
            {
                ResultCode.EntryAlreadyExists => AdminChangeOutcome.NameTaken,
                // Something was put inside it after SHIP looked: it's no longer what the admin confirmed.
                ResultCode.NotAllowedOnNonLeaf => AdminChangeOutcome.Conflict,
                _ => Outcome(code),
            };
        }
        catch (LdapException ex)
        {
            LogLifecycleChangeFailed(_logger, admin.SamAccountName, action, target.ToString("D"), ex.ErrorCode.ToString(CultureInfo.InvariantCulture), ex.Message);
            return AdminChangeOutcome.Failed;
        }
    }

    private static AdminChangeOutcome Outcome(ResultCode? code) => code switch
    {
        ResultCode.InsufficientAccessRights => AdminChangeOutcome.AccessDenied,
        ResultCode.NoSuchObject => AdminChangeOutcome.NotFound,
        ResultCode.ConstraintViolation or ResultCode.UnwillingToPerform or ResultCode.InvalidAttributeSyntax or ResultCode.ObjectClassViolation
            or ResultCode.NamingViolation or ResultCode.NotAllowedOnRdn or ResultCode.UndefinedAttributeType
            or ResultCode.AttributeOrValueExists or ResultCode.InvalidDNSyntax or ResultCode.AffectsMultipleDsas => AdminChangeOutcome.ValueRejected,
        _ => AdminChangeOutcome.Failed,
    };

    [LoggerMessage(EventId = 7203, Level = LogLevel.Warning, Message = "Active Directory refused {Action} of {Target} for admin {Admin}: {Result} ({Reason}).")]
    private static partial void LogLifecycleChangeFailed(ILogger logger, string admin, string action, string target, string result, string reason);
}
