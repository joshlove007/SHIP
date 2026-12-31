using System.DirectoryServices.Protocols;
using System.Globalization;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.RecycleBin;

namespace Ship.Broker;

// The AD Recycle Bin. Everything runs as the signed-in admin (S4U), so Active Directory's own permissions decide who may list
// Deleted Objects and restore from it (the Reanimate Tombstones right, Domain Admins by default). Deleted objects are named by
// objectGUID; the new DN of a restore is built by the broker core from a container it read as the admin. Turning the Recycle
// Bin on is never done here.
internal sealed partial class ActiveDirectory : IRecycleBinDirectory
{
    // LDAP_SERVER_SHOW_RECYCLED_OID: deleted and recycled objects alike. Once the Recycle Bin is on, Show Deleted alone leaves
    // recycled objects out, and the console lists those too (as not restorable).
    private const string ShowRecycledOid = "1.2.840.113556.1.4.2064";

    // GUID_DELETED_OBJECTS_CONTAINER_W: the domain's Deleted Objects container, whatever it's called.
    private const string DeletedObjectsWellKnownGuid = "18E2EA80684F11D2B9AA00C04F79F805";

    public Task<RecycleBinState> ReadStateAsync(DirectoryAccount admin, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser(admin, connection =>
        {
            if (ReadBase(connection, null, "configurationNamingContext", "rootDomainNamingContext") is not { } root ||
                Text(root, "configurationNamingContext") is not { } configuration)
            {
                return new RecycleBinState(null, null, null, false, null);
            }

            var forestRoot = Text(root, "rootDomainNamingContext");
            var directoryService = ReadBase(connection, $"CN=Directory Service,CN=Windows NT,CN=Services,{configuration}", "msDS-deletedObjectLifetime", "tombstoneLifetime");
            return new RecycleBinState(
                IsRecycleBinOn(connection, configuration),
                directoryService is null ? null : Number(directoryService, "msDS-deletedObjectLifetime"),
                directoryService is null ? null : Number(directoryService, "tombstoneLifetime"),
                directoryService is not null,
                forestRoot);
        }), cancellationToken);

    public Task<AdminEntryPage?> SearchDeletedAsync(DirectoryAccount admin, string ldapFilter, IReadOnlyList<string> attributes, int maxEntries, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser<AdminEntryPage?>(admin, connection =>
        {
            var request = new SearchRequest($"<WKGUID={DeletedObjectsWellKnownGuid},{_baseDn.Value}>", ldapFilter, SearchScope.OneLevel, Requested(attributes));
            AddShowDeleted(request);
            request.Controls.Add(new ExtendedDNControl(ExtendedDNFlag.StandardString));
            // Newest deletions first, so a search that stops at maxEntries keeps the recent ones. Not critical: a DC that
            // can't sort (too many to sort in memory) returns them unsorted, and the core still sorts what it gets.
            request.Controls.Add(new SortRequestControl(new System.DirectoryServices.Protocols.SortKey("whenChanged", null, reverseOrder: true)) { IsCritical = false });
            var paging = new PageResultRequestControl(Math.Min(SearchPageSize, maxEntries + 1));
            request.Controls.Add(paging);
            var found = new List<AdminEntry>();
            try
            {
                while (true)
                {
                    var response = (SearchResponse)connection.SendRequest(request);
                    found.AddRange(response.Entries.Cast<SearchResultEntry>().Select(entry => ToAdminEntry(connection, entry, int.MaxValue, followRanges: false)));
                    if (found.Count > maxEntries)
                    {
                        return new AdminEntryPage([.. found.Take(maxEntries)], true);
                    }

                    if (response.Controls.OfType<PageResultResponseControl>().FirstOrDefault()?.Cookie is not { Length: > 0 } cookie)
                    {
                        return new AdminEntryPage(found, false);
                    }

                    paging.Cookie = cookie;
                }
            }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode is ResultCode.NoSuchObject or ResultCode.InsufficientAccessRights)
            {
                // Without the right to list it, Deleted Objects isn't there for the admin.
                return null;
            }
        }), cancellationToken);

    public Task<AdminEntry?> ReadDeletedAsync(DirectoryAccount admin, Guid id, IReadOnlyList<string> attributes, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser(admin, connection =>
        {
            var request = new SearchRequest(GuidDn(id), "(objectClass=*)", SearchScope.Base, Requested(attributes));
            AddShowDeleted(request);
            request.Controls.Add(new ExtendedDNControl(ExtendedDNFlag.StandardString));
            try
            {
                var response = (SearchResponse)connection.SendRequest(request);
                return response.Entries.Count == 1 ? ToAdminEntry(connection, response.Entries[0], int.MaxValue, followRanges: false) : null;
            }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode is ResultCode.NoSuchObject or ResultCode.Referral or ResultCode.InvalidDNSyntax)
            {
                return null;
            }
        }), cancellationToken);

    public Task<IReadOnlyList<string>?> ReadDeletedMemberOfAsync(DirectoryAccount admin, Guid id, string deletedDistinguishedName, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser<IReadOnlyList<string>?>(admin, connection =>
        {
            try
            {
                // The object's own back links.
                var read = new SearchRequest(GuidDn(id), "(objectClass=*)", SearchScope.Base, "memberOf");
                AddShowDeleted(read);
                AddShowDeactivatedLinks(read);
                var response = (SearchResponse)connection.SendRequest(read);
                if (response.Entries.Count != 1)
                {
                    return null;
                }

                var entry = ToAdminEntry(connection, response.Entries[0], int.MaxValue, followRanges: false);
                if (entry.IsTruncated("memberOf"))
                {
                    return null;
                }

                var groups = entry.Texts("memberOf").ToHashSet(StringComparer.OrdinalIgnoreCase);

                // And the forward links: the groups that still name it.
                var search = new SearchRequest(_baseDn.Value, $"(&(objectClass=group)(member={LdapFilter.Escape(deletedDistinguishedName)}))", SearchScope.Subtree, "objectGUID");
                AddShowDeactivatedLinks(search);
                var paging = new PageResultRequestControl(SearchPageSize);
                search.Controls.Add(paging);
                while (true)
                {
                    var page = (SearchResponse)connection.SendRequest(search);
                    groups.UnionWith(page.Entries.Cast<SearchResultEntry>().Select(found => found.DistinguishedName));
                    if (page.Controls.OfType<PageResultResponseControl>().FirstOrDefault()?.Cookie is not { Length: > 0 } cookie)
                    {
                        return [.. groups];
                    }

                    paging.Cookie = cookie;
                }
            }
            catch (DirectoryOperationException)
            {
                return null;
            }
        }), cancellationToken);

    // LDAP_SERVER_SHOW_DEACTIVATED_LINK_OID: links of and to deleted objects, which AD otherwise hides. Critical, so a DC
    // that doesn't know it fails the read rather than answering with no memberships. Extended DNs name each group by GUID.
    private static void AddShowDeactivatedLinks(SearchRequest request)
    {
        request.Controls.Add(new DirectoryControl("1.2.840.113556.1.4.2065", null, isCritical: true, serverSide: true));
        request.Controls.Add(new ExtendedDNControl(ExtendedDNFlag.StandardString));
    }

    public Task<AdminChangeOutcome> RestoreAsync(DirectoryAccount admin, Guid id, string newDistinguishedName, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            try
            {
                return AsUser(admin, connection =>
                {
                    // Active Directory's restore ("reanimation"): isDeleted removed and the new DN set in one modify of the deleted object.
                    var request = new ModifyRequest(GuidDn(id));
                    request.Modifications.Add(new DirectoryAttributeModification { Name = "isDeleted", Operation = DirectoryAttributeOperation.Delete });
                    request.Modifications.Add(Replace("distinguishedName", newDistinguishedName));
                    request.Controls.Add(new ShowDeletedControl());
                    connection.SendRequest(request);
                    return AdminChangeOutcome.Done;
                });
            }
            catch (DirectoryOperationException ex)
            {
                var code = ex.Response?.ResultCode;
                LogRestoreFailed(_logger, admin.SamAccountName, id.ToString("D"), code?.ToString() ?? "unknown", ex.Response?.ErrorMessage ?? ex.Message);
                return code == ResultCode.EntryAlreadyExists ? AdminChangeOutcome.NameTaken : Outcome(code);
            }
            catch (LdapException ex)
            {
                LogRestoreFailed(_logger, admin.SamAccountName, id.ToString("D"), ex.ErrorCode.ToString(CultureInfo.InvariantCulture), ex.Message);
                return AdminChangeOutcome.Failed;
            }
        }, cancellationToken);

    /// <summary>
    /// Whether the Recycle Bin is on: CN=Partitions lists it in msDS-EnabledFeature, or the feature's msDS-EnabledFeatureBL
    /// links back to CN=Partitions. Null when neither can be read.
    /// </summary>
    private static bool? IsRecycleBinOn(LdapConnection connection, string configuration)
    {
        bool? partitions = ReadBase(connection, $"CN=Partitions,{configuration}", "msDS-EnabledFeature") is { } entry
            ? Texts(entry, "msDS-EnabledFeature").Any(feature => feature.StartsWith("CN=Recycle Bin Feature,", StringComparison.OrdinalIgnoreCase))
            : null;
        if (partitions == true)
        {
            return true;
        }

        var feature = ReadBase(connection, $"CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,{configuration}", "msDS-EnabledFeatureBL");
        return feature is not null && Texts(feature, "msDS-EnabledFeatureBL").Any(link => link.StartsWith("CN=Partitions,", StringComparison.OrdinalIgnoreCase))
            ? true
            : partitions;
    }

    /// <summary>One entry by DN (null: the rootDSE), or null when it doesn't exist or can't be read.</summary>
    private static SearchResultEntry? ReadBase(LdapConnection connection, string? distinguishedName, params string[] attributes)
    {
        try
        {
            var response = (SearchResponse)connection.SendRequest(new SearchRequest(distinguishedName, "(objectClass=*)", SearchScope.Base, attributes));
            return response.Entries.Count == 1 ? response.Entries[0] : null;
        }
        catch (DirectoryOperationException)
        {
            return null;
        }
    }

    private static void AddShowDeleted(SearchRequest request)
    {
        request.Controls.Add(new ShowDeletedControl());
        request.Controls.Add(new DirectoryControl(ShowRecycledOid, null, isCritical: true, serverSide: true));
    }

    [LoggerMessage(EventId = 7452, Level = LogLevel.Warning, Message = "Active Directory refused restoring {Target} for admin {Admin}: {Result} ({Reason}).")]
    private static partial void LogRestoreFailed(ILogger logger, string admin, string target, string result, string reason);
}
