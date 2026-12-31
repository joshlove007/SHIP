using System.Globalization;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.DirectoryText;
using Ship.Core.Directory;
using Ship.Ldap.Client;
using Ship.Ldap.Filters;

namespace Ship.Ldap.Directory;

// Groups, OUs and the tree. The Windows broker reads and writes these as the admin through S4U, so Active Directory's own
// permissions decide what each admin sees and changes. LDAP has no way to act as the admin: the service account decides
// instead. So only the day-to-day part is offered, only by a broker (not the portal's direct LDAP mode) and only for Active
// Directory and Samba (IAdminObjectDirectory.IsLimited, see AdminObjects.LimitedOperations): reading anything the service account can read (Authenticated Users can read nearly
// everything, and SHIP never asks for a secret), and writing only inside DirectLdap:AdminOus.
// The attribute editor, permissions, history, copy, rename, move, queries and the rest stay refused: the broker core does that
// before any of them is called.
internal sealed partial class LdapDirectory : IAdminObjectDirectory, IAdminAccountDirectory
{
    private const int MaxRangeValues = 5000;

    private static readonly string[] ClassSchemaAttributes =
        ["lDAPDisplayName", "subClassOf", "auxiliaryClass", "systemAuxiliaryClass", "mayContain", "systemMayContain", "mustContain", "systemMustContain"];

    private static readonly string[] AttributeSchemaAttributes =
        ["lDAPDisplayName", "attributeSyntax", "oMSyntax", "isSingleValued", "systemOnly", "systemFlags", "linkID", "searchFlags", "rangeLower", "rangeUpper"];

    // Permissive modify: adding a value that's there, or removing one that isn't, is not an error.
    private const string PermissiveModifyOid = "1.2.840.113556.1.4.1413";

    // The only attribute the limited console changes (through AdminObjects.LimitedOperations): who is in a group.
    private const string MembershipAttribute = "member";

    bool IAdminObjectDirectory.IsAvailable => false;

    bool IAdminObjectDirectory.IsLimited => _objects;

    /// <summary>
    /// For "must change at next sign-in": OpenLDAP has no "cannot change password" permission (ppolicy decides), so users may
    /// change theirs. Active Directory keeps it in the account's permissions. A broker's connection reads them (with the user's
    /// own SID and groups, so a deny for a group counts) and judges them as the Windows broker does; anything it can't read is
    /// unknown, so callers refuse to require a change. The portal's direct LDAP mode doesn't read them: unknown.
    /// </summary>
    public Task<bool?> ReadCannotChangePasswordAsync(DirectoryAccount admin, Guid user, CancellationToken cancellationToken)
    {
        if (!_objects)
        {
            return Task.FromResult<bool?>(_ad ? null : false);
        }

        return AsServiceAccount<bool?>(async session =>
        {
            try
            {
                if (await FindUserByIdAsync(session, user, ["objectSid"], cancellationToken) is not { } entry ||
                    SidText.ToBytes(ReadSid(entry)) is not { } own ||
                    await GroupsOfAsync(session, entry, cancellationToken) is not { } groups ||
                    await session.ReadDaclAsync(entry.DistinguishedName, cancellationToken) is not { } descriptor)
                {
                    return null;
                }

                var token = groups.Select(group => SidText.ToBytes(group.Sid)).Append(own).OfType<byte[]>().ToList();
                return ChangePasswordRights.IsDenied(descriptor, token);
            }
            catch (Exception ex) when (ex is LdapResultException or FormatException or InvalidOperationException)
            {
                return null;
            }
        }, cancellationToken);
    }

    public Task<AdminChangeOutcome> SetCannotChangePasswordAsync(DirectoryAccount admin, Guid user, bool cannotChange, CancellationToken cancellationToken) =>
        throw ObjectsUnavailable();

    public Task<AdminEntry?> ReadAsync(DirectoryAccount admin, AdminTarget? target, IReadOnlyCollection<string> attributes, int maxValues, CancellationToken cancellationToken)
    {
        RequireObjects();
        return AsServiceAccount<AdminEntry?>(async session =>
        {
            var wanted = Requested(attributes);
            LdapEntry? entry;
            if (target is null)
            {
                var domain = await ReadBaseAsync(session, BaseDn, wanted, cancellationToken);
                entry = domain.Count > 0 ? domain[0] : null;
            }
            else
            {
                var filter = target.ObjectGuid is { } guid
                    ? IdFilter(guid)
                    : target.Sid is { } sid && SidText.ToBytes(sid) is { } sidBytes ? $"(objectSid={Escape(sidBytes)})" : null;
                if (filter is null)
                {
                    return null;
                }

                var found = await SearchLinkedAsync(session, BaseDn, LdapScope.Subtree, filter, wanted, 2, cancellationToken);
                entry = found.Count == 1 ? found[0] : null;
            }

            // The service account is nobody's object to look at or edit; to the console it doesn't exist.
            return entry is null || IsServiceAccount(entry) ? null : ToAdminEntry(entry, maxValues);
        }, cancellationToken);
    }

    public Task<AdminEntryPage> SearchAsync(DirectoryAccount admin, AdminEntrySearch search, CancellationToken cancellationToken)
    {
        RequireObjects();
        return AsServiceAccount(async session =>
        {
            var baseDn = BaseDn;
            if (search.Base is { } id)
            {
                var parent = await session.SearchAsync(BaseDn, LdapScope.Subtree, IdFilter(id), ["1.1"], 2, cancellationToken);
                if (parent.Count != 1)
                {
                    return new AdminEntryPage([], false);
                }

                baseDn = parent[0].DistinguishedName;
            }

            IReadOnlyList<LdapEntry> found;
            try
            {
                found = await SearchLinkedAsync(
                    session, baseDn, search.Subtree ? LdapScope.Subtree : LdapScope.OneLevel, search.LdapFilter, Requested(search.Attributes), search.MaxEntries + 1, cancellationToken);
            }
            catch (LdapResultException ex) when (ex.ResultCode == LdapResultCodes.NoSuchObject)
            {
                return new AdminEntryPage([], false);
            }

            var entries = found.Where(entry => !IsServiceAccount(entry)).ToList();
            return new AdminEntryPage([.. entries.Take(search.MaxEntries).Select(entry => ToAdminEntry(entry, int.MaxValue))], found.Count > search.MaxEntries);
        }, cancellationToken);
    }

    // Only group membership is changed here, and only on groups inside DirectLdap:AdminOus that don't lead to a protected group: the
    // console's other edits (the attribute editor, rename, move, delete) aren't offered. Anything else is refused as if the directory had.
    public async Task<AdminChangeOutcome> ModifyAsync(
        DirectoryAccount admin, Guid target, IReadOnlyList<AdminModification> modifications, bool permissive, CancellationToken cancellationToken)
    {
        RequireObjects();
        var names = string.Join(", ", modifications.Select(modification => modification.Name));
        if (modifications.Count == 0)
        {
            return AdminChangeOutcome.AccessDenied;
        }

        try
        {
            return await AsServiceAccount(async session =>
            {
                var found = await session.SearchAsync(BaseDn, LdapScope.Subtree, IdFilter(target), ["objectClass"], 2, cancellationToken);
                if (found.Count != 1)
                {
                    return AdminChangeOutcome.NotFound;
                }

                var dn = found[0].DistinguishedName;
                if (!MayChange(dn))
                {
                    LogOutsideAdminOus(_logger, admin.SamAccountName, $"change {names}", target.ToString("D"));
                    return AdminChangeOutcome.AccessDenied;
                }

                // Membership only, value by value: replacing the whole list could empty a group.
                if (!found[0].Texts("objectClass").Contains("group", StringComparer.OrdinalIgnoreCase) ||
                    modifications.Any(modification => modification.Replace || !string.Equals(modification.Name, MembershipAttribute, StringComparison.OrdinalIgnoreCase)))
                {
                    LogNotOffered(_logger, admin.SamAccountName, names, target);
                    return AdminChangeOutcome.AccessDenied;
                }

                if (await LeadsToProtectedGroupAsync(session, found[0], cancellationToken))
                {
                    LogProtectedMembership(_logger, admin.SamAccountName, dn);
                    return AdminChangeOutcome.AccessDenied;
                }

                var changes = new List<LdapModification>();
                foreach (var modification in modifications)
                {
                    if (modification.Remove.Count > 0)
                    {
                        changes.Add(new LdapModification(LdapModificationKind.Delete, modification.Name, modification.Remove));
                    }

                    if (modification.Add.Count > 0)
                    {
                        changes.Add(new LdapModification(LdapModificationKind.Add, modification.Name, modification.Add));
                    }
                }

                await session.ModifyAsync(dn, changes, permissive ? new LdapControl(PermissiveModifyOid, false, null) : null, cancellationToken);
                return AdminChangeOutcome.Done;
            }, cancellationToken);
        }
        catch (LdapResultException ex)
        {
            LogAdminObjectChangeFailed(_logger, admin.SamAccountName, names, target, ex.ResultCode.ToString(CultureInfo.InvariantCulture), ex.DiagnosticMessage);
            return ex.ResultCode switch
            {
                LdapResultCodes.InsufficientAccessRights => AdminChangeOutcome.AccessDenied,
                LdapResultCodes.NoSuchObject => AdminChangeOutcome.NotFound,
                // A value to remove was gone, or a value to add was already there.
                LdapResultCodes.NoSuchAttribute or LdapResultCodes.AttributeOrValueExists => AdminChangeOutcome.Conflict,
                LdapResultCodes.ConstraintViolation or LdapResultCodes.UnwillingToPerform or LdapResultCodes.InvalidAttributeSyntax or LdapResultCodes.ObjectClassViolation
                    or LdapResultCodes.UndefinedAttributeType => AdminChangeOutcome.ValueRejected,
                _ => AdminChangeOutcome.Failed,
            };
        }
    }

    public async Task<bool> RefusesMembershipAsync(DirectoryAccount admin, Guid group, CancellationToken cancellationToken)
    {
        if (!_objects)
        {
            return false;
        }

        try
        {
            return await AsServiceAccount(async session =>
            {
                var found = await session.SearchAsync(BaseDn, LdapScope.Subtree, IdFilter(group), ["objectClass"], 2, cancellationToken);
                return found.Count != 1 || await LeadsToProtectedGroupAsync(session, found[0], cancellationToken);
            }, cancellationToken);
        }
        catch (LdapResultException)
        {
            return true;
        }
    }

    /// <summary>
    /// Whether changing this group's members could hand out protected rights: it, or a group it's nested in, is one of
    /// <see cref="DirectLdapPolicy.ProtectedGroups"/>, or it's nested in a group marked protected (adminCount). Active Directory
    /// marks such nested groups itself and guards them; Samba doesn't, and a broad service account could otherwise add anyone to
    /// them. Refused whatever <c>Admin:AllowProtectedAccounts</c> says, since no recent sign-in can be asked for from here (a group
    /// that itself has adminCount follows that setting in the broker core). What can't be told counts as protected.
    /// </summary>
    private async Task<bool> LeadsToProtectedGroupAsync(ILdapSession session, LdapEntry group, CancellationToken cancellationToken)
    {
        var parents = await session.SearchAsync(BaseDn, LdapScope.Subtree,
            $"(&{GroupsFilter}(member:{OpenLdapFilter.InChainRule}:={LdapFilter.Escape(group.DistinguishedName)}))", ["adminCount"], MaxGroups + 1, cancellationToken);
        List<LdapEntry> chain = [group, .. parents];
        if (parents.Count > MaxGroups || parents.Any(entry => AccountAttributeText.IsProtected(entry.Text("adminCount"))))
        {
            return true;
        }

        foreach (var name in _policy.CurrentValue.ProtectedGroups.Where(name => !string.IsNullOrWhiteSpace(name)))
        {
            if (await FindGroupAsync(session, name, ["cn"], cancellationToken) is not { } protectedGroup)
            {
                LogProtectedGroupMissing(_logger, name);
                return true;
            }

            if (chain.Any(entry => LdapDn.AreEqual(entry.DistinguishedName, protectedGroup.DistinguishedName)))
            {
                return true;
            }
        }

        return false;
    }

    // The schema, for checking object templates' attribute values. Readable by every authenticated user.
    public Task<DirectorySchema> ReadSchemaAsync(DirectoryAccount admin, CancellationToken cancellationToken)
    {
        RequireObjects();
        return AsServiceAccount(async session =>
        {
            var root = await ReadAsync(session, string.Empty, "(objectClass=*)", ["schemaNamingContext"], cancellationToken);
            var classes = new List<ClassDefinition>();
            var attributes = new List<AttributeDefinition>();
            if (root?.Text("schemaNamingContext") is not { Length: > 0 } schema)
            {
                return new DirectorySchema(classes, attributes);
            }

            await session.SearchEachAsync(schema, LdapScope.OneLevel, "(objectClass=classSchema)", ClassSchemaAttributes, entry =>
            {
                if (entry.Text("lDAPDisplayName") is { Length: > 0 } name)
                {
                    classes.Add(new ClassDefinition(
                        name,
                        entry.Text("subClassOf"),
                        [.. entry.Texts("auxiliaryClass"), .. entry.Texts("systemAuxiliaryClass")],
                        [.. entry.Texts("mayContain"), .. entry.Texts("systemMayContain")],
                        [.. entry.Texts("mustContain"), .. entry.Texts("systemMustContain")]));
                }

                return true;
            }, cancellationToken);
            await session.SearchEachAsync(schema, LdapScope.OneLevel, "(objectClass=attributeSchema)", AttributeSchemaAttributes, entry =>
            {
                if (entry.Text("lDAPDisplayName") is { Length: > 0 } name)
                {
                    attributes.Add(new AttributeDefinition(
                        name,
                        entry.Text("attributeSyntax") ?? string.Empty,
                        (int)(Number(entry, "oMSyntax") ?? 0),
                        string.Equals(entry.Text("isSingleValued"), "TRUE", StringComparison.OrdinalIgnoreCase),
                        string.Equals(entry.Text("systemOnly"), "TRUE", StringComparison.OrdinalIgnoreCase),
                        (int)(Number(entry, "systemFlags") ?? 0),
                        (int?)Number(entry, "linkID"),
                        (int)(Number(entry, "searchFlags") ?? 0),
                        Number(entry, "rangeLower"),
                        Number(entry, "rangeUpper")));
                }

                return true;
            }, cancellationToken);
            return new DirectorySchema(classes, attributes);
        }, cancellationToken);
    }

    private static long? Number(LdapEntry entry, string attribute) =>
        long.TryParse(entry.Text(attribute), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var value) ? value : null;

    // Permissions aren't read (they'd need the security descriptor and its parsing as the admin): unknown, which never reads as "not protected".
    public Task<bool?> IsProtectedFromDeletionAsync(DirectoryAccount admin, Guid target, CancellationToken cancellationToken) =>
        Task.FromResult<bool?>(null);

    private void RequireObjects()
    {
        if (!_objects)
        {
            throw ObjectsUnavailable();
        }
    }

    /// <summary>
    /// The attribute list as LDAP sends it. An empty list means "every attribute" in LDAP, which would read what the core left
    /// out, so it becomes "1.1" (no attributes) instead.
    /// </summary>
    private static string[] Requested(IReadOnlyCollection<string> attributes) => attributes.Count == 0 ? ["1.1"] : [.. attributes];

    private static async Task<IReadOnlyList<LdapEntry>> ReadBaseAsync(ILdapSession session, string dn, string[] attributes, CancellationToken cancellationToken)
    {
        try
        {
            return await SearchLinkedAsync(session, dn, LdapScope.Base, "(objectClass=*)", attributes, 1, cancellationToken);
        }
        catch (LdapResultException ex) when (ex.ResultCode == LdapResultCodes.NoSuchObject)
        {
            return [];
        }
    }

    /// <summary>
    /// A search with the extended DN control. The server then writes each entry's own DN that way too; it's made plain again,
    /// so it compares and can be used like any other, while DN values keep the GUIDs the console links by.
    /// </summary>
    private static async Task<IReadOnlyList<LdapEntry>> SearchLinkedAsync(
        ILdapSession session, string baseDn, LdapScope scope, string filter, string[] attributes, int sizeLimit, CancellationToken cancellationToken)
    {
        var found = await session.SearchExtendedAsync(baseDn, scope, filter, attributes, sizeLimit, cancellationToken);
        return [.. found.Select(entry => entry.DistinguishedName.StartsWith('<')
            ? new LdapEntry(AdminObjectText.ParseLink(entry.DistinguishedName).DistinguishedName,
                entry.AttributeNames.ToDictionary(name => name, entry.Bytes, StringComparer.OrdinalIgnoreCase))
            : entry)];
    }

    /// <summary>
    /// An entry with every attribute's raw values. A server that answers a long list in ranges (<c>member;range=0-1499</c>) is
    /// read as far as it was sent and marked truncated, never as if that were the whole list. More than <paramref name="maxValues"/>
    /// values are cut off and marked too.
    /// </summary>
    internal static AdminEntry ToAdminEntry(LdapEntry entry, int maxValues)
    {
        var attributes = new Dictionary<string, AdminEntryValues>(StringComparer.OrdinalIgnoreCase);
        // Ranged parts last: Active Directory also returns the attribute itself, empty, which mustn't replace them.
        foreach (var returned in entry.AttributeNames.OrderBy(name => name.Contains(";range=", StringComparison.OrdinalIgnoreCase)))
        {
            var values = entry.Bytes(returned);
            var range = returned.IndexOf(";range=", StringComparison.OrdinalIgnoreCase);
            if (range < 0)
            {
                attributes[returned] = new AdminEntryValues([.. values.Take(maxValues)], values.Count > maxValues);
                continue;
            }

            // "member;range=0-1499" is a first part; "member;range=1500-*" would be the last (SHIP never asks for it, so it's still partial).
            var last = returned[(range + 7)..].Split('-') is [_, var end] ? end : "*";
            var name = returned[..range];
            var seen = attributes.TryGetValue(name, out var before) ? before.Values : [];
            var all = new List<byte[]>(seen);
            all.AddRange(values);
            attributes[name] = new AdminEntryValues([.. all.Take(Math.Min(maxValues, MaxRangeValues))], last != "*" || all.Count > maxValues);
        }

        return new AdminEntry(entry.DistinguishedName, attributes);
    }

    private static NotSupportedException ObjectsUnavailable() =>
        new("The attribute editor, permissions and the rest of the object console need the broker on a domain controller; this directory connection works through one service account.");

    [LoggerMessage(EventId = 3221, Level = LogLevel.Warning, Message = "Admin {Admin}: changing {Attributes} on object {Target} refused: this directory connection only changes who is in a group.")]
    private static partial void LogNotOffered(ILogger logger, string admin, string attributes, Guid target);

    [LoggerMessage(EventId = 3222, Level = LogLevel.Warning, Message = "Admin {Admin}: changing the members of {Group} refused: it is, or is nested in, a protected group (or that couldn't be told).")]
    private static partial void LogProtectedMembership(ILogger logger, string admin, string group);

    [LoggerMessage(EventId = 7103, Level = LogLevel.Warning, Message = "The directory refused a change of {Attributes} on object {Target} for admin {Admin}: {Result} ({Reason}).")]
    private static partial void LogAdminObjectChangeFailed(ILogger logger, string admin, string attributes, Guid target, string result, string reason);
}
