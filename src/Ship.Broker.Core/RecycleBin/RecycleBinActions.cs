using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminLifecycle;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.RecycleBin;

/// <summary>
/// The shared path of the Recycle Bin operations: the admin check (and the refusal in direct LDAP mode, event 7104), whether
/// the Recycle Bin is on, reading deleted objects of this domain as the admin, and the audit events (7450, 7451 and 7453),
/// which name the admin and the object by name, objectGUID and DN, never attribute values.
/// </summary>
public sealed partial class RecycleBinActions(
    AdminGate gate, AdminObjects objects, IRecycleBinDirectory directory, IOptionsMonitor<RecycleBinPolicy> policy, ILogger<RecycleBinActions> logger)
{
    public AdminGate Gate => gate;

    public AdminObjects Objects => objects;

    public IRecycleBinDirectory Directory => directory;

    /// <summary>The section as it is now. Throws when it can't be used, so the operations refuse rather than fall back to defaults.</summary>
    public RecycleBinPolicy Policy => policy.CurrentValue;

    /// <summary>The admin, once the session, the admin group and the directory connection allow the console; otherwise the refusal.</summary>
    public async Task<(AdminSession? Admin, BrokerResponse? Refusal)> EnterAsync(BrokerRequest request, SessionRequest? session, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var (admin, refusal) = await gate.EnterAsync(request, session, cancellationToken);
        if (admin is null)
        {
            return (null, refusal);
        }

        return objects.Unavailable(request, admin) is { } unavailable ? (null, unavailable) : (admin, null);
    }

    /// <summary>As <see cref="EnterAsync"/>, and only while the Recycle Bin is on (SHIP not being able to tell counts as off).</summary>
    public async Task<(AdminSession? Admin, BrokerResponse? Refusal)> EnterRecycleBinAsync(
        BrokerRequest request, SessionRequest? session, string action, CancellationToken cancellationToken)
    {
        var (admin, refusal) = await EnterAsync(request, session, cancellationToken);
        if (admin is null)
        {
            return (null, refusal);
        }

        var state = await directory.ReadStateAsync(admin.Account, cancellationToken);
        if (state.Enabled == true)
        {
            return (admin, null);
        }

        return (null, Refuse(request, admin, action, "the AD Recycle Bin", RecycleBinErrorCodes.RecycleBinOff,
            state.Enabled == false
                ? "The AD Recycle Bin isn't on in this forest, so deleted objects can't be restored with SHIP."
                : "SHIP can't tell whether the AD Recycle Bin is on, so it doesn't restore anything.",
            state.Enabled == false ? "the AD Recycle Bin is off" : "whether the AD Recycle Bin is on can't be read"));
    }

    /// <summary>
    /// What's read of deleted objects: <see cref="RecycleBinText.Attributes"/> without what the console never reads. Throws when
    /// that drops something the rules rest on, so nothing is listed or restored on a guess.
    /// </summary>
    public IReadOnlyList<string> Attributes
    {
        get
        {
            var attributes = objects.Rules.Without(RecycleBinText.Attributes);
            return RecycleBinText.Decisive.FirstOrDefault(name => !attributes.Contains(name, StringComparer.OrdinalIgnoreCase)) is { } missing
                ? throw new InvalidOperationException($"{missing} isn't read, but SHIP decides on it, so deleted objects aren't listed or restored.")
                : attributes;
        }
    }

    private string? _domainDn;

    /// <summary>The domain's DN, read once (as the first admin who needs it).</summary>
    public async Task<string> DomainDnAsync(AdminSession admin, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        if (_domainDn is { } known)
        {
            return known;
        }

        var domain = await objects.ReadInDomainAsync(admin.Account, null, ["objectGUID"], 1, cancellationToken)
            ?? throw new InvalidOperationException("The domain object couldn't be read.");
        return _domainDn = domain.DistinguishedName;
    }

    /// <summary>A deleted object in this domain's Deleted Objects container, as the admin reads it; null when there's none (or it isn't one SHIP restores).</summary>
    public async Task<DeletedObject?> ReadDeletedAsync(AdminSession admin, Guid id, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        var attributes = Attributes;
        if (await directory.ReadDeletedAsync(admin.Account, id, attributes, cancellationToken) is not { } entry ||
            ToDeleted(entry, await DomainDnAsync(admin, cancellationToken)) is not { } deleted)
        {
            return null;
        }

        AuditScope.AddTarget(deleted.Item.Id, AdminObjectText.SidText(entry.Bytes("objectSid")));
        return deleted;
    }

    /// <summary>
    /// What the console shows of a deleted object, or null when it isn't a deleted user, group, computer, contact or OU directly
    /// in this domain's Deleted Objects container. Anything SHIP can't read counts against it: a recycled flag it can't make out
    /// is recycled, and the critical-object rules of the console apply as they do to live objects.
    /// </summary>
    public static DeletedObject? ToDeleted(AdminEntry entry, string domainDn)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(domainDn);
        if (AdminObjects.Id(entry) is not { } id || !entry.Flag("isDeleted") ||
            !string.Equals(AdminDirectoryText.ParentDn(entry.DistinguishedName), RecycleBinText.DeletedObjectsDn(domainDn), StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var kind = AdminObjectText.KindOf(entry.Texts("objectClass"));
        if (!RecycleBinText.IsRestorableKind(kind))
        {
            return null;
        }

        var sid = AdminObjectText.SidText(entry.Bytes("objectSid"));
        var sam = entry.Text("sAMAccountName");
        var name = entry.Text("msDS-LastKnownRDN") is { Length: > 0 } known ? known : RecycleBinText.LiveName(entry.DistinguishedName);
        var recycled = entry.Text("isRecycled") is { } flag && !flag.Trim().Equals("FALSE", StringComparison.OrdinalIgnoreCase);
        var critical = AdminObjectText.IsCriticalObject(kind, entry.DistinguishedName, sid, sam, entry.Number("userAccountControl"),
            AccountAttributeText.IsCriticalSystemObject(entry.Text("isCriticalSystemObject")));
        var link = entry.Text("lastKnownParent") is { Length: > 0 } parentDn ? AdminObjectText.ParseLink(parentDn) : null;
        var parent = link is null || link.DistinguishedName.Length == 0 ? null : new AdminDeletedParent(
            link.Id,
            RecycleBinText.ContainerKind(link.DistinguishedName),
            RecycleBinText.LiveName(link.DistinguishedName),
            RecycleBinText.IsDeletedDn(link.DistinguishedName) ? RecycleBinText.LiveName(link.DistinguishedName) : PathOf(link.DistinguishedName),
            RecycleBinText.IsDeletedDn(link.DistinguishedName),
            Exists: RecycleBinText.IsDeletedDn(link.DistinguishedName));
        var detail = kind switch
        {
            AdminObjectKind.User => entry.Text("userPrincipalName"),
            AdminObjectKind.Computer or AdminObjectKind.ServiceAccount => entry.Text("dNSHostName"),
            AdminObjectKind.Group => entry.Number("groupType") is { } groupType ? AdminObjectText.DescribeGroup(groupType) : null,
            AdminObjectKind.Contact => entry.Text("mail"),
            _ => null,
        };
        var item = new AdminDeletedObject(id, kind, name, sam, detail, AdminObjectText.GeneralizedTime(entry.Text("whenChanged")), parent, !recycled,
            AccountAttributeText.IsProtected(entry.Text("adminCount")), critical);
        return new DeletedObject(entry, item, link);
    }

    /// <summary>
    /// The objects with their last known parents looked up as the admin: a parent that isn't deleted shows its name and place
    /// now, or doesn't exist (gone, or hidden from the admin).
    /// </summary>
    public async Task<IReadOnlyList<AdminDeletedObject>> WithParentsAsync(AdminSession admin, IReadOnlyList<AdminDeletedObject> items, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(items);
        var ids = items.Select(item => item.LastKnownParent).OfType<AdminDeletedParent>().Where(parent => !parent.Deleted)
            .Select(parent => parent.Id).OfType<Guid>().Distinct().ToList();
        var found = await objects.ResolveAsync(admin.Account, ids, cancellationToken);
        return [.. items.Select(item => item.LastKnownParent is { Deleted: false } parent
            ? item with
            {
                LastKnownParent = parent.Id is { } id && found.TryGetValue(id, out var summary)
                    ? parent with { Kind = summary.Kind, Name = summary.Name, Location = PathOf(summary), Exists = true }
                    : parent with { Exists = false },
            }
            : item)];
    }

    /// <summary>Where an OU or container is, with its own name: <c>example.test/Staff</c>.</summary>
    public static string PathOf(AdminObjectSummary summary)
    {
        ArgumentNullException.ThrowIfNull(summary);
        return summary.Kind == AdminObjectKind.Domain ? summary.Name : $"{summary.Location}/{summary.Name}";
    }

    private static string PathOf(string distinguishedName) => RecycleBinText.ContainerKind(distinguishedName) == AdminObjectKind.Domain
        ? AdminDirectoryText.ContainerPath(distinguishedName)
        : $"{AdminDirectoryText.ContainerPath(distinguishedName)}/{RecycleBinText.LiveName(distinguishedName)}";

    /// <summary>What a restore that didn't go through means for the admin: (code, message, reason for the log).</summary>
    public static (string Code, string Message, string Reason) Describe(AdminChangeOutcome outcome) => outcome switch
    {
        AdminChangeOutcome.NotFound => (AdminErrorCodes.NotFound,
            "It, or the place it goes, doesn't exist anymore, or you can't see it. Reload and try again.", "the object or its new parent disappeared"),
        AdminChangeOutcome.AccessDenied => (AdminErrorCodes.AccessDenied,
            "Active Directory says you don't have permission to restore it. That takes the Reanimate tombstones right on the domain (Domain Admins have it) and permission to create it where it goes.",
            "Active Directory denied access"),
        AdminChangeOutcome.NameTaken => (AdminLifecycleErrorCodes.NameTaken, "Something there already has that name. Choose a new name or another place.", "the name is taken"),
        AdminChangeOutcome.ValueRejected => (AdminErrorCodes.ValueRejected,
            "Active Directory refused to restore it there. Another object may use its username, sign-in name or service principal names, or it can't go in that container.",
            "Active Directory refused the restore"),
        AdminChangeOutcome.Conflict => (AdminErrorCodes.ChangedMeanwhile, "It changed since you looked. Reload and try again.", "the object changed meanwhile"),
        _ => (BrokerErrorCodes.BrokerError, "The directory couldn't restore it. The broker's event log has the details.", "the directory reported an error"),
    };

    public BrokerResponse Refuse(BrokerRequest request, AdminSession admin, string action, string target, string code, string message, string reason)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(admin);
        LogRefused(logger, admin.Account.SamAccountName, action, target, reason);
        return BrokerResponse.Fail(request.Id, code, message);
    }

    /// <summary>Logs a refusal without building a response (for an object after others were already restored).</summary>
    public void Refused(AdminSession admin, string action, string target, string reason)
    {
        ArgumentNullException.ThrowIfNull(admin);
        LogRefused(logger, admin.Account.SamAccountName, action, target, reason);
    }

    public void Restored(AdminSession admin, string target, string details)
    {
        ArgumentNullException.ThrowIfNull(admin);
        LogRestored(logger, admin.Account.SamAccountName, target, details);
    }

    public void Partial(AdminSession admin, string target, string what)
    {
        ArgumentNullException.ThrowIfNull(admin);
        LogPartial(logger, admin.Account.SamAccountName, target, what);
    }

    [LoggerMessage(EventId = 7450, Level = LogLevel.Information, Message = "Admin {Admin} restored {Target} from the AD Recycle Bin: {Details}.")]
    private static partial void LogRestored(ILogger logger, string admin, string target, string details);

    [LoggerMessage(EventId = 7451, Level = LogLevel.Warning, Message = "Admin {Admin}: {Action} of {Target} refused: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string admin, string action, string target, string reason);

    [LoggerMessage(EventId = 7453, Level = LogLevel.Warning, Message = "Admin {Admin}: restoring {Target} only partly applied: {What}.")]
    private static partial void LogPartial(ILogger logger, string admin, string target, string what);
}
