using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.AdminCreate;

/// <summary>
/// <see cref="AdminCreateOperations.CheckNames"/>: tells the wizard which of the names typed so far are taken, so the admin
/// can fix them before the last step. Only the field is named, never the object that holds the name. The check runs with
/// the broker's rights (names of objects the admin can't see still count); creating checks again.
/// </summary>
public sealed class AdminNameCheckOperation(AdminObjectActions actions, AdminObjects objects, IAdminCreateDirectory directory) : IBrokerOperation
{
    public string Name => AdminCreateOperations.CheckNames;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminNameCheckRequest>(request, out var input) || !Enum.IsDefined(input.Kind) ||
            (input.Parent is not null && AdminTarget.Parse(input.Parent) is not { ObjectGuid: not null }))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, refusal) = await actions.Gate.EnterAsync(request, input.Session, cancellationToken);
        if (admin is null)
        {
            return refusal!;
        }

        if (AdminCreateOperation.Unavailable(objects, directory, request, admin) is { } unavailable)
        {
            return unavailable;
        }

        // Names that don't fit aren't looked up; the wizard says what's wrong with them instead.
        var clashes = new List<AdminNameClash>();
        string? Usable(string? value, bool valid, string field, string problem)
        {
            if (AdminNewObjects.Optional(value) is null)
            {
                return null;
            }

            if (!valid)
            {
                clashes.Add(new AdminNameClash(field, problem));
                return null;
            }

            return value;
        }

        var kind = input.Kind;
        var nameValid = kind == AdminNewObjectKind.Computer ? AdminNewObjectRules.IsComputerName(input.Name) : AdminNewObjectRules.IsName(input.Name);
        var name = Usable(input.Name, nameValid, Field(AdminNameField.Name), kind == AdminNewObjectKind.Computer
            ? "Use up to 15 letters, digits and hyphens."
            : $"Use 1 to {AdminNewObjectRules.MaxNameLength} characters, without spaces at either end.");
        var sam = kind switch
        {
            AdminNewObjectKind.User => Usable(input.SamAccountName, AdminNewObjectRules.IsSamAccountName(input.SamAccountName, AdminNewObjectRules.MaxUserSamLength),
                Field(AdminNameField.SamAccountName), $"Use up to {AdminNewObjectRules.MaxUserSamLength} characters, without \" / \\ [ ] : ; | = , + * ? < > @."),
            AdminNewObjectKind.Group => Usable(input.SamAccountName, AdminNewObjectRules.IsSamAccountName(input.SamAccountName, AdminNewObjectRules.MaxGroupSamLength),
                Field(AdminNameField.SamAccountName), $"Use up to {AdminNewObjectRules.MaxGroupSamLength} characters, without \" / \\ [ ] : ; | = , + * ? < > @."),
            AdminNewObjectKind.Computer => Usable(input.SamAccountName, AdminNewObjectRules.IsComputerName(input.SamAccountName),
                Field(AdminNameField.SamAccountName), "Use up to 15 letters, digits and hyphens.") is { } computer ? computer.ToUpperInvariant() + "$" : null,
            _ => null,
        };
        var upn = kind == AdminNewObjectKind.User
            ? Usable(input.UserPrincipalName, input.UserPrincipalName?.LastIndexOf('@') is var at and > 0 &&
                AdminNewObjectRules.IsUpnPrefix(input.UserPrincipalName[..at.Value]) && AdminNewObjectRules.IsDomainName(input.UserPrincipalName[(at.Value + 1)..]),
                Field(AdminNameField.UserPrincipalName), "Use a sign-in name like first.last, without spaces or @.")
            : null;
        var mail = kind is AdminNewObjectKind.User or AdminNewObjectKind.Group or AdminNewObjectKind.Contact
            ? Usable(input.Mail, AdminNewObjectRules.IsMail(input.Mail), Field(AdminNameField.Mail), "That isn't an email address.")
            : null;

        string? childDn = null;
        if (name is not null && input.Parent is not null &&
            await objects.Directory.ReadAsync(admin.Account, AdminTarget.Parse(input.Parent)!, ["objectGUID"], 1, cancellationToken) is { } parent)
        {
            childDn = AdminNewObjects.ChildDistinguishedName(kind, name, parent.DistinguishedName);
        }

        if (childDn is not null || sam is not null || upn is not null || mail is not null)
        {
            var taken = await directory.FindNameClashesAsync(new AdminNameQuery(childDn, sam, upn, mail, kind == AdminNewObjectKind.User), cancellationToken);
            clashes.AddRange(taken.Order().Select(field => new AdminNameClash(Field(field), Message(kind, field))));
        }

        return BrokerResponse.Ok(request.Id, new AdminNameCheck(clashes));
    }

    /// <summary>The request field a name belongs to, as the wizard knows it.</summary>
    public static string Field(AdminNameField field) => field switch
    {
        AdminNameField.Name => "name",
        AdminNameField.SamAccountName => "samAccountName",
        AdminNameField.UserPrincipalName => "userPrincipalName",
        _ => "mail",
    };

    /// <summary>What to tell the admin about a name that's taken.</summary>
    public static string Message(AdminNewObjectKind kind, AdminNameField field) => field switch
    {
        AdminNameField.Name => kind == AdminNewObjectKind.OrganizationalUnit
            ? "Something with this name is already in that place."
            : "Something with this name is already in that container.",
        AdminNameField.SamAccountName => "This pre-Windows 2000 name is already used in the domain (or someone already signs in with it).",
        AdminNameField.UserPrincipalName => "Someone already signs in with this name.",
        _ => "This email address is already used.",
    };
}
