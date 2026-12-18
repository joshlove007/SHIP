using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Security.AccessControl;
using System.Security.Principal;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;

namespace Ship.Broker;

// Groups, computers, OUs and the attribute editor. Everything runs as the signed-in admin (S4U), so Active Directory's own
// permissions decide what each admin can see and change. This file only moves raw entries: which attributes are read,
// what values mean and what may be written is decided in Ship.Broker.Core (AdminObjects, AdminAttributeSheets).
internal sealed partial class ActiveDirectory : IAdminObjectDirectory
{
    private const int SearchPageSize = 500;

    // ADUC's "Protect object from accidental deletion" denies Everyone DELETE and DELETE_TREE on the object.
    private const int DeleteAndDeleteTree = 0x10000 | 0x40;

    private static readonly string[] ClassSchemaAttributes =
        ["lDAPDisplayName", "subClassOf", "auxiliaryClass", "systemAuxiliaryClass", "mayContain", "systemMayContain", "mustContain", "systemMustContain"];

    private static readonly string[] AttributeSchemaAttributes =
        ["lDAPDisplayName", "attributeSyntax", "oMSyntax", "isSingleValued", "systemOnly", "systemFlags", "linkID", "searchFlags", "rangeLower", "rangeUpper"];

    public Task<AdminEntry?> ReadAsync(DirectoryAccount admin, AdminTarget? target, IReadOnlyCollection<string> attributes, int maxValues, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser(admin, connection =>
        {
            var dn = target is null ? _baseDn.Value : target.ObjectGuid is { } guid ? GuidDn(guid) : $"<SID={target.Sid}>";
            var request = new SearchRequest(dn, "(objectClass=*)", SearchScope.Base, Requested(attributes));
            request.Controls.Add(new ExtendedDNControl(ExtendedDNFlag.StandardString));
            try
            {
                var response = (SearchResponse)connection.SendRequest(request);
                return response.Entries.Count == 1 ? ToAdminEntry(connection, response.Entries[0], maxValues, followRanges: true) : null;
            }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode is ResultCode.NoSuchObject or ResultCode.Referral or ResultCode.InvalidDNSyntax)
            {
                return null;
            }
        }), cancellationToken);

    public Task<AdminEntryPage> SearchAsync(DirectoryAccount admin, AdminEntrySearch search, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser(admin, connection => SearchEntries(
            connection, search.Base is { } id ? GuidDn(id) : _baseDn.Value, search.LdapFilter, search.Subtree ? SearchScope.Subtree : SearchScope.OneLevel,
            search.Attributes, search.MaxEntries)), cancellationToken);

    /// <summary>
    /// Up to <paramref name="maxEntries"/> entries, read a page at a time with DN values in extended form, and whether there
    /// were more. A base that doesn't exist (or that the user can't see) finds nothing.
    /// </summary>
    private static AdminEntryPage SearchEntries(LdapConnection connection, string baseDn, string filter, SearchScope scope, IReadOnlyCollection<string> attributes, int maxEntries)
    {
        var request = new SearchRequest(baseDn, filter, scope, Requested(attributes));
        request.Controls.Add(new ExtendedDNControl(ExtendedDNFlag.StandardString));
        var paging = new PageResultRequestControl(Math.Min(SearchPageSize, maxEntries + 1));
        request.Controls.Add(paging);
        var found = new List<AdminEntry>();
        var more = false;
        try
        {
            while (true)
            {
                var response = (SearchResponse)connection.SendRequest(request);
                found.AddRange(response.Entries.Cast<SearchResultEntry>().Select(entry => ToAdminEntry(connection, entry, int.MaxValue, followRanges: false)));
                var cookie = response.Controls.OfType<PageResultResponseControl>().FirstOrDefault()?.Cookie;
                if (found.Count > maxEntries)
                {
                    more = true;
                    break;
                }

                if (cookie is not { Length: > 0 })
                {
                    break;
                }

                paging.Cookie = cookie;
            }
        }
        catch (DirectoryOperationException ex) when (ex.Response?.ResultCode is ResultCode.NoSuchObject or ResultCode.Referral)
        {
            return new AdminEntryPage([], false);
        }

        return new AdminEntryPage([.. found.Take(maxEntries)], more);
    }

    public Task<DirectorySchema> ReadSchemaAsync(DirectoryAccount admin, CancellationToken cancellationToken)
    {
        var schemaDn = SchemaDn();
        return Task.Run(() => AsUser(admin, connection =>
        {
            var classes = PagedSearch(connection, schemaDn, "(objectClass=classSchema)", ClassSchemaAttributes).Select(entry =>
            {
                var name = Text(entry, "lDAPDisplayName") ?? string.Empty;
                return new ClassDefinition(
                    name,
                    Text(entry, "subClassOf"),
                    [.. Texts(entry, "auxiliaryClass"), .. Texts(entry, "systemAuxiliaryClass")],
                    [.. Texts(entry, "mayContain"), .. Texts(entry, "systemMayContain")],
                    [.. Texts(entry, "mustContain"), .. Texts(entry, "systemMustContain")]);
            });
            var attributes = PagedSearch(connection, schemaDn, "(objectClass=attributeSchema)", AttributeSchemaAttributes).Select(entry => new AttributeDefinition(
                Text(entry, "lDAPDisplayName") ?? string.Empty,
                Text(entry, "attributeSyntax") ?? string.Empty,
                Number(entry, "oMSyntax") is { } omSyntax ? (int)omSyntax : 0,
                string.Equals(Text(entry, "isSingleValued"), "TRUE", StringComparison.OrdinalIgnoreCase),
                string.Equals(Text(entry, "systemOnly"), "TRUE", StringComparison.OrdinalIgnoreCase),
                Number(entry, "systemFlags") is { } systemFlags ? (int)systemFlags : 0,
                Number(entry, "linkID") is { } linkId ? (int)linkId : null,
                Number(entry, "searchFlags") is { } searchFlags ? (int)searchFlags : 0,
                Number(entry, "rangeLower"),
                Number(entry, "rangeUpper")));
            return new DirectorySchema(classes.Where(item => item.Name.Length > 0).ToList(), attributes.Where(item => item.Name.Length > 0).ToList());
        }), cancellationToken);
    }

    public Task<bool?> IsProtectedFromDeletionAsync(DirectoryAccount admin, Guid target, CancellationToken cancellationToken) =>
        Task.Run(() => AsUser<bool?>(admin, connection =>
        {
            var request = new SearchRequest(GuidDn(target), "(objectClass=*)", SearchScope.Base, "nTSecurityDescriptor");
            request.Controls.Add(new SecurityDescriptorFlagControl(System.DirectoryServices.Protocols.SecurityMasks.Dacl));
            try
            {
                var response = (SearchResponse)connection.SendRequest(request);
                if (response.Entries.Count != 1 || Bytes(response.Entries[0], "nTSecurityDescriptor") is not { } bytes)
                {
                    return null;
                }

                var everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
                var descriptor = new RawSecurityDescriptor(bytes, 0);
                return descriptor.DiscretionaryAcl?.OfType<QualifiedAce>().Any(ace =>
                    ace.AceQualifier == AceQualifier.AccessDenied && ace.SecurityIdentifier == everyone &&
                    (ace.AccessMask & DeleteAndDeleteTree) == DeleteAndDeleteTree &&
                    !(ace is ObjectAce objectAce && objectAce.ObjectAceFlags.HasFlag(ObjectAceFlags.ObjectAceTypePresent))) ?? false;
            }
            catch (DirectoryOperationException)
            {
                return null;
            }
        }), cancellationToken);

    public Task<AdminChangeOutcome> ModifyAsync(DirectoryAccount admin, Guid target, IReadOnlyList<AdminModification> modifications, bool permissive, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            var names = string.Join(", ", modifications.Select(modification => modification.Name));
            try
            {
                return AsUser(admin, connection =>
                {
                    var request = new ModifyRequest(GuidDn(target));
                    foreach (var modification in modifications)
                    {
                        if (modification.Replace)
                        {
                            request.Modifications.Add(Values(modification.Name, DirectoryAttributeOperation.Replace, modification.Add));
                            continue;
                        }

                        if (modification.Remove.Count > 0)
                        {
                            request.Modifications.Add(Values(modification.Name, DirectoryAttributeOperation.Delete, modification.Remove));
                        }

                        if (modification.Add.Count > 0)
                        {
                            request.Modifications.Add(Values(modification.Name, DirectoryAttributeOperation.Add, modification.Add));
                        }
                    }

                    if (permissive)
                    {
                        request.Controls.Add(new PermissiveModifyControl());
                    }

                    connection.SendRequest(request);
                    return AdminChangeOutcome.Done;
                });
            }
            catch (DirectoryOperationException ex)
            {
                var code = ex.Response?.ResultCode;
                LogAdminObjectChangeFailed(_logger, admin.SamAccountName, names, target, code?.ToString() ?? "unknown", ex.Response?.ErrorMessage ?? ex.Message);
                return code switch
                {
                    ResultCode.InsufficientAccessRights => AdminChangeOutcome.AccessDenied,
                    ResultCode.NoSuchObject => AdminChangeOutcome.NotFound,
                    // A value to remove was gone, or a value to add (or a second one for a single-valued attribute) was already there.
                    ResultCode.NoSuchAttribute or ResultCode.AttributeOrValueExists => AdminChangeOutcome.Conflict,
                    ResultCode.ConstraintViolation or ResultCode.UnwillingToPerform or ResultCode.InvalidAttributeSyntax or ResultCode.ObjectClassViolation
                        or ResultCode.NotAllowedOnRdn or ResultCode.UndefinedAttributeType => AdminChangeOutcome.ValueRejected,
                    _ => AdminChangeOutcome.Failed,
                };
            }
            catch (LdapException ex)
            {
                LogAdminObjectChangeFailed(_logger, admin.SamAccountName, names, target, ex.ErrorCode.ToString(CultureInfo.InvariantCulture), ex.Message);
                return AdminChangeOutcome.Failed;
            }
        }, cancellationToken);

    /// <summary>
    /// The attribute list as LDAP sends it. An empty list means "every attribute" in LDAP, which would read secrets the core
    /// left out, so it becomes "1.1" (no attributes) instead.
    /// </summary>
    private static string[] Requested(IReadOnlyCollection<string> attributes) => attributes.Count == 0 ? ["1.1"] : [.. attributes];

    private static DirectoryAttributeModification Values(string name, DirectoryAttributeOperation operation, IReadOnlyList<byte[]> values)
    {
        var modification = new DirectoryAttributeModification { Name = name, Operation = operation };
        foreach (var value in values)
        {
            modification.Add(value);
        }

        return modification;
    }

    /// <summary>
    /// An entry with every attribute's raw values. Active Directory sends large multi-valued attributes in ranges
    /// (<c>member;range=0-1499</c>); with <paramref name="followRanges"/> the rest is read in further ranges up to
    /// <paramref name="maxValues"/>, and the attribute is marked truncated when there were more.
    /// </summary>
    private static AdminEntry ToAdminEntry(LdapConnection connection, SearchResultEntry entry, int maxValues, bool followRanges)
    {
        var attributes = new Dictionary<string, AdminEntryValues>(StringComparer.OrdinalIgnoreCase);
        foreach (string returned in entry.Attributes.AttributeNames)
        {
            var values = entry.Attributes[returned].GetValues(typeof(byte[])).Cast<byte[]>().ToList();
            var range = returned.IndexOf(";range=", StringComparison.OrdinalIgnoreCase);
            if (range < 0)
            {
                attributes[returned] = new AdminEntryValues(values);
                continue;
            }

            var name = returned[..range];
            var end = returned[(range + 7)..].Split('-') is [_, var last] ? last : "*";
            while (end != "*" && followRanges && values.Count < maxValues && int.TryParse(end, CultureInfo.InvariantCulture, out var upper))
            {
                (var more, end) = ReadRange(connection, entry, name, upper + 1);
                if (more.Count == 0)
                {
                    break;
                }

                values.AddRange(more);
            }

            attributes[name] = new AdminEntryValues([.. values.Take(maxValues)], end != "*" || values.Count > maxValues);
        }

        return new AdminEntry(entry.DistinguishedName, attributes);
    }

    private static (List<byte[]> Values, string End) ReadRange(LdapConnection connection, SearchResultEntry entry, string name, int start)
    {
        var link = AdminObjectText.ParseLink(entry.DistinguishedName);
        var request = new SearchRequest(link.Id is { } id ? GuidDn(id) : link.DistinguishedName, "(objectClass=*)", SearchScope.Base,
            $"{name};range={start.ToString(CultureInfo.InvariantCulture)}-*");
        request.Controls.Add(new ExtendedDNControl(ExtendedDNFlag.StandardString));
        var response = (SearchResponse)connection.SendRequest(request);
        if (response.Entries.Count != 1)
        {
            return ([], "*");
        }

        foreach (string returned in response.Entries[0].Attributes.AttributeNames)
        {
            var range = returned.IndexOf(";range=", StringComparison.OrdinalIgnoreCase);
            if (range > 0 && string.Equals(returned[..range], name, StringComparison.OrdinalIgnoreCase))
            {
                var end = returned[(range + 7)..].Split('-') is [_, var last] ? last : "*";
                return ([.. response.Entries[0].Attributes[returned].GetValues(typeof(byte[])).Cast<byte[]>()], end);
            }
        }

        return ([], "*");
    }

    private static List<SearchResultEntry> PagedSearch(LdapConnection connection, string baseDn, string filter, string[] attributes)
    {
        var request = new SearchRequest(baseDn, filter, SearchScope.OneLevel, attributes);
        var paging = new PageResultRequestControl(SearchPageSize);
        request.Controls.Add(paging);
        var found = new List<SearchResultEntry>();
        while (true)
        {
            var response = (SearchResponse)connection.SendRequest(request);
            found.AddRange(response.Entries.Cast<SearchResultEntry>());
            if (response.Controls.OfType<PageResultResponseControl>().FirstOrDefault()?.Cookie is not { Length: > 0 } cookie)
            {
                return found;
            }

            paging.Cookie = cookie;
        }
    }

    private static long? Number(SearchResultEntry entry, string name) =>
        long.TryParse(Text(entry, name), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var value) ? value : null;

    [LoggerMessage(EventId = 7103, Level = LogLevel.Warning, Message = "Active Directory refused a change of {Attributes} on object {Target} for admin {Admin}: {Result} ({Reason}).")]
    private static partial void LogAdminObjectChangeFailed(ILogger logger, string admin, string attributes, Guid target, string result, string reason);
}
