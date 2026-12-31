using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.AdminCreate;

/// <summary>
/// <see cref="AdminCreateOperations.Options"/>: what the New wizard offers for one kind of object: whether the container it
/// was opened from can hold it, the templates for that kind (each checked against the directory as the admin now), and for
/// users the forest's UPN suffixes.
/// </summary>
public sealed class AdminCreateOptionsOperation(AdminObjectActions actions, AdminObjects objects, AdminTemplates templates, IAdminCreateDirectory directory) : IBrokerOperation
{
    public string Name => AdminCreateOperations.Options;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminCreateOptionsRequest>(request, out var input) || !Enum.IsDefined(input.Kind) ||
            (input.Parent is not null && AdminTarget.Parse(input.Parent) is not { ObjectGuid: not null }))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await actions.Gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (AdminCreateOperation.Unavailable(objects, directory, request, admin, input.Kind) is { } unavailable)
        {
            return unavailable;
        }

        AdminObjectSummary? parent = null;
        string? parentProblem = null;
        if (input.Parent is not null)
        {
            var entry = await objects.ReadInDomainAsync(admin.Account, AdminTarget.Parse(input.Parent)!, objects.Rules.Without(AdminCreateContainers.Attributes), AdminObjects.MaxValues, cancellationToken);
            if (entry is null || AdminObjects.ToSummary(entry) is not { } summary)
            {
                parentProblem = "That container doesn't exist, or you can't see it.";
            }
            else if (AdminCreateContainers.Problem(input.Kind, entry) is { } problem)
            {
                parentProblem = problem;
            }
            else
            {
                parent = summary;
            }
        }

        var suffixes = input.Kind == AdminNewObjectKind.User ? await directory.UpnSuffixesAsync(cancellationToken) : [];
        var policy = templates.Policy;
        var offered = new List<AdminTemplateInfo>();
        foreach (var template in policy?.For(input.Kind) ?? [])
        {
            var resolved = await templates.ResolveAsync(admin.Account, template, log: true, cancellationToken);
            offered.Add(new AdminTemplateInfo(
                template.Name.Trim(),
                resolved.DefaultContainer is { } container ? AdminObjects.ToSummary(container) : null,
                resolved.Problem,
                [.. resolved.Values.Select(value => new AdminTemplateValue(value.Key, value.Value))],
                [.. resolved.Groups.Select(AdminObjects.ToSummary).OfType<AdminObjectSummary>()],
                AdminNewObjects.Optional(template.UpnSuffix?.Trim()),
                template.MustChangePassword,
                template.PasswordNeverExpires,
                template.Disabled,
                template.GroupScope,
                template.SecurityGroup));
        }

        return BrokerResponse.Ok(request.Id, new AdminCreateOptions(input.Kind, parent, parentProblem, suffixes, offered, TemplatesUnavailable: policy is null));
    }
}
