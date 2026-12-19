using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Security.Principal;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminDelegation;

namespace Ship.Broker;

// The Permissions tab and the Delegate control wizard. Everything runs as the signed-in admin (S4U), so Active Directory's
// own permissions decide who may read and change an object's permissions. Only the owner and DACL are read, and only the
// DACL is written (SecurityDescriptorFlagControl, through DaclWrite like every other permissions change), so auditing (the SACL) is never read and the owner and group never
// change. Which entries change is decided in Ship.Broker.Core (AdminDelegationPlanner, AdminDelegationRemoveOperation).
internal sealed partial class ActiveDirectory : IAdminDelegationDirectory
{
    private static readonly string[] SchemaGuidAttributes = ["lDAPDisplayName", "schemaIDGUID", "attributeSecurityGUID"];

    private static readonly string[] ExtendedRightAttributes = ["cn", "displayName", "rightsGuid", "validAccesses"];

    public Task<byte[]?> ReadSecurityAsync(DirectoryAccount admin, Guid target, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser(admin, connection =>
        {
            try
            {
                return ReadDescriptor(connection, target, System.DirectoryServices.Protocols.SecurityMasks.Owner | System.DirectoryServices.Protocols.SecurityMasks.Dacl);
            }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode is ResultCode.NoSuchObject or ResultCode.InsufficientAccessRights or ResultCode.Referral)
            {
                return null;
            }
        }), cancellationToken);

    public Task<AdminChangeOutcome> WriteDaclAsync(DirectoryAccount admin, Guid target, SecurityDescriptorData expected, byte[] descriptor, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            ArgumentNullException.ThrowIfNull(expected);
            try
            {
                // The same DACL write as every other permissions change (DaclWrite): read again on this connection right
                // before writing, written only when it changes the object's own entries, and read back afterwards. A DACL
                // (or its inheritance flags) that changed since the core read it is a conflict, so the core reads and checks
                // everything again instead of writing over it. A write whose read-back differs is reported as unverified, not
                // tried again: a fresh read would then look like someone else's change, and the write was made.
                return AsUser(admin, connection => DaclWrite.Apply(
                    target,
                    () => ReadAnyDacl(connection, target),
                    current => expected.SameDacl(SecurityDescriptorData.Parse(current))
                        ? DaclEdit.To(descriptor)
                        : DaclEdit.Stop(AdminChangeOutcome.Conflict),
                    updated => WriteDacl(connection, target, updated),
                    AdminChangeOutcome.AccessDenied,
                    AdminChangeOutcome.Unverified));
            }
            catch (DirectoryOperationException ex)
            {
                var code = ex.Response?.ResultCode;
                LogDelegationWriteFailed(_logger, admin.SamAccountName, target, code?.ToString() ?? "unknown", ex.Response?.ErrorMessage ?? ex.Message);
                return code switch
                {
                    ResultCode.InsufficientAccessRights => AdminChangeOutcome.AccessDenied,
                    ResultCode.NoSuchObject => AdminChangeOutcome.NotFound,
                    ResultCode.ConstraintViolation or ResultCode.UnwillingToPerform or ResultCode.InvalidAttributeSyntax => AdminChangeOutcome.ValueRejected,
                    _ => AdminChangeOutcome.Failed,
                };
            }
            catch (FormatException ex)
            {
                LogDelegationWriteFailed(_logger, admin.SamAccountName, target, "unreadable permissions", ex.Message);
                return AdminChangeOutcome.Failed;
            }
            catch (LdapException ex)
            {
                LogDelegationWriteFailed(_logger, admin.SamAccountName, target, ex.ErrorCode.ToString(CultureInfo.InvariantCulture), ex.Message);
                return AdminChangeOutcome.Failed;
            }
        }, cancellationToken);

    public Task<AccessNames> ReadAccessNamesAsync(DirectoryAccount admin, CancellationToken cancellationToken)
    {
        var schemaDn = SchemaDn();
        return Task.Run(() => AsUser(admin, connection =>
        {
            var classes = PagedSearch(connection, schemaDn, "(objectClass=classSchema)", SchemaGuidAttributes).Select(ToSchemaName).OfType<SchemaName>().ToList();
            var attributes = PagedSearch(connection, schemaDn, "(objectClass=attributeSchema)", SchemaGuidAttributes).Select(ToSchemaName).OfType<SchemaName>().ToList();
            var root = (SearchResponse)connection.SendRequest(new SearchRequest(null, "(objectClass=*)", SearchScope.Base, "configurationNamingContext"));
            var configuration = Text(root.Entries[0], "configurationNamingContext") ?? throw new InvalidOperationException("The DC didn't report its configuration naming context.");
            var rights = PagedSearch(connection, $"CN=Extended-Rights,{configuration}", "(objectClass=controlAccessRight)", ExtendedRightAttributes)
                .Select(entry => Text(entry, "cn") is { } name && Guid.TryParse(Text(entry, "rightsGuid"), out var id)
                    ? new RightName(name, Text(entry, "displayName") ?? name, id, (int)(Number(entry, "validAccesses") ?? 0))
                    : null)
                .OfType<RightName>()
                .ToList();
            return new AccessNames(classes, attributes, rights);
        }), cancellationToken);
    }

    public Task<IReadOnlyList<string>?> ReadTokenGroupsAsync(DirectoryAccount admin, Guid principal, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser<IReadOnlyList<string>?>(admin, connection =>
        {
            try
            {
                // tokenGroups is constructed, and only for a base search.
                var response = (SearchResponse)connection.SendRequest(new SearchRequest(GuidDn(principal), "(objectClass=*)", SearchScope.Base, "tokenGroups"));
                if (response.Entries.Count != 1 || !response.Entries[0].Attributes.Contains("tokenGroups"))
                {
                    return null;
                }

                return [.. response.Entries[0].Attributes["tokenGroups"].GetValues(typeof(byte[])).Cast<byte[]>().Select(sid => new SecurityIdentifier(sid, 0).Value)];
            }
            catch (DirectoryOperationException)
            {
                return null;
            }
        }), cancellationToken);

    /// <summary>The parts of the object's security descriptor <paramref name="parts"/> asks for, or null when none came back.</summary>
    private static byte[]? ReadDescriptor(LdapConnection connection, Guid target, System.DirectoryServices.Protocols.SecurityMasks parts)
    {
        var request = new SearchRequest(GuidDn(target), "(objectClass=*)", SearchScope.Base, "nTSecurityDescriptor");
        request.Controls.Add(new SecurityDescriptorFlagControl(parts));
        var response = (SearchResponse)connection.SendRequest(request);
        return response.Entries.Count == 1 ? Bytes(response.Entries[0], "nTSecurityDescriptor") : null;
    }

    private static SchemaName? ToSchemaName(SearchResultEntry entry) =>
        Text(entry, "lDAPDisplayName") is { Length: > 0 } name && Bytes(entry, "schemaIDGUID") is { Length: 16 } id
            ? new SchemaName(name, new Guid(id), Bytes(entry, "attributeSecurityGUID") is { Length: 16 } set ? new Guid(set) : null)
            : null;

    [LoggerMessage(EventId = 7533, Level = LogLevel.Warning, Message = "Active Directory refused changing the permissions of {Target} for admin {Admin}: {Result} ({Reason}).")]
    private static partial void LogDelegationWriteFailed(ILogger logger, string admin, Guid target, string result, string reason);
}
