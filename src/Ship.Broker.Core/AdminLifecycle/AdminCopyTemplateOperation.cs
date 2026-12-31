using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.AdminLifecycle;

/// <summary>
/// <see cref="AdminLifecycleOperations.CopyTemplate"/>: what a copy of a user would get, read as the admin, for the copy form
/// to show (and let the admin change) before anything is created. Nothing identifying or secret is read.
/// </summary>
public sealed class AdminCopyTemplateOperation(AdminLifecycleActions actions, AdminUserCopies copies) : IBrokerOperation
{
    private const string Action = "copy user (form)";

    public string Name => AdminLifecycleOperations.CopyTemplate;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminObjectRequest>(request, out var input) || AdminTarget.Parse(input.Target) is not { } target)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await actions.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        var (source, missing) = await actions.ReadAsync(request, admin, target, Action, cancellationToken);
        if (source is null)
        {
            return missing!;
        }

        if (source.Details.Summary.Kind != AdminObjectKind.User)
        {
            return actions.Refuse(request, admin, Action, source, AdminErrorCodes.WrongKind, "Only users can be copied.", "not a user");
        }

        if (await actions.RuleAsync(admin, source, needsRecentSignIn: false, cancellationToken) is { Code: not AdminErrorCodes.ReauthenticationRequired } refused)
        {
            return actions.Refuse(request, admin, Action, source, refused.Code, refused.Message, refused.Reason);
        }

        var policy = actions.Policy;
        var copyable = await copies.CopyableAsync(admin.Account, policy, cancellationToken);
        var entry = await actions.Objects.Directory.ReadAsync(admin.Account, AdminTarget.FromGuid(source.Id),
            actions.Objects.Rules.Without([.. copyable.Keys, "objectGUID", "sAMAccountName", "userPrincipalName", "memberOf", "msDS-parentdistname"]),
            AdminObjects.MaxValues, cancellationToken);
        if (entry is null)
        {
            return actions.Failed(request, admin, Action, source, AdminChangeOutcome.NotFound);
        }

        var sam = entry.Text("sAMAccountName");
        var attributes = new List<AdminCopyValue>();
        foreach (var (name, definition) in copyable)
        {
            var isLink = AdminAttributeRules.SyntaxOf(definition) == AdminAttributeSyntax.DistinguishedName;
            var values = entry.Texts(name)
                .Select(text => isLink ? Link(text) : new AdminAttributeValue(Placeholder(name, text, sam)))
                .OfType<AdminAttributeValue>()
                .Take(AdminUserCopyRequest.MaxValuesPerAttribute)
                .ToList();
            if (values.Count > 0)
            {
                attributes.Add(new AdminCopyValue(definition.Name, AdminLifecycleText.Label(definition.Name), values, isLink));
            }
        }

        AdminObjectSummary? container = null;
        if (entry.Text("msDS-parentdistname") is { } parent && AdminObjectText.ParseLink(parent).Id is { } parentId &&
            await actions.Objects.ReadAsync(admin.Account, AdminTarget.FromGuid(parentId), cancellationToken) is { } parentState &&
            AdminLifecycleText.DestinationProblem(parentState) is null)
        {
            container = parentState.Details.Summary;
        }

        var (groups, more) = await copies.GroupsAsync(admin.Account, [.. entry.Texts("memberOf").Select(AdminObjectText.ParseLink)], AdminUserCopyRequest.MaxGroups, cancellationToken);
        var upn = entry.Text("userPrincipalName");
        var suffix = upn is not null && upn.LastIndexOf('@') is > 0 and var at ? upn[(at + 1)..] : null;
        var suffixes = await actions.Directory.UpnSuffixesAsync(cancellationToken);
        return BrokerResponse.Ok(request.Id, new AdminUserCopyTemplate(
            source.Details.Summary,
            container,
            attributes,
            [.. groups.OrderBy(group => group.Name, StringComparer.CurrentCultureIgnoreCase)],
            more || entry.IsTruncated("memberOf"),
            suffix is not null && suffixes.Contains(suffix, StringComparer.OrdinalIgnoreCase) ? suffix : null,
            [.. suffixes]));
    }

    private static AdminAttributeValue? Link(string text)
    {
        var link = AdminObjectText.ParseLink(text);
        return link.Id is { } id ? new AdminAttributeValue(link.Name, id) : null;
    }

    // ADUC shows the original's username in profile and home folder paths as %username%, so the copy gets its own. Only the
    // user's own folder (the last part of the path) is the username; a server or share name that happens to contain it stays.
    private static string Placeholder(string name, string text, string? sam)
    {
        if (sam is not { Length: > 0 } || !AdminLifecycleText.UsernamePaths.Contains(name))
        {
            return text;
        }

        var trimmed = text.TrimEnd('\\', '/');
        var cut = trimmed.LastIndexOfAny(['\\', '/']) + 1;
        return cut > 0 && string.Equals(trimmed[cut..], sam, StringComparison.OrdinalIgnoreCase)
            ? trimmed[..cut] + AdminLifecycleText.UsernamePlaceholder + text[trimmed.Length..]
            : text;
    }
}
