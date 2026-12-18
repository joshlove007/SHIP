using System.Globalization;
using Ship.Broker.Core.DirectoryText;
using Ship.Channel;

namespace Ship.Broker.Core.AdminCreate;

/// <summary>
/// Turns a checked <see cref="AdminCreateRequest"/> into the names to check and the LDAP add, the way ADUC builds them:
/// users and computers start disabled (a user is enabled once its password is set), groups get their groupType from scope
/// and type, computers are pre-staged workstation accounts.
/// </summary>
public static class AdminNewObjects
{
    public const int AccountDisabled = 0x2;
    public const int PasswordNotRequired = 0x20;
    public const int NormalAccount = 0x200;
    public const int WorkstationTrustAccount = 0x1000;
    public const int DontExpirePassword = 0x10000;

    /// <summary>A new user until its password is set: a normal account, disabled.</summary>
    public const int NewUserFlags = NormalAccount | AccountDisabled;

    /// <summary>A pre-staged computer, as ADUC creates one: a workstation account that may join with a blank password.</summary>
    public const int NewComputerFlags = WorkstationTrustAccount | PasswordNotRequired;

    /// <summary>The fields that are missing or don't fit, by their wizard labels; empty when the request can be used.</summary>
    public static List<string> Problems(AdminCreateRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var problems = new List<string>();
        void Check(bool ok, string label)
        {
            if (!ok && !problems.Contains(label))
            {
                problems.Add(label);
            }
        }

        var parts = new object?[] { request.User, request.Group, request.Ou, request.Contact, request.Computer }.Count(part => part is not null);
        Check(parts == 1 && Part(request) is not null, "Kind of object");
        Check(AdminNewObjectRules.IsName(request.Name), request.Kind == AdminNewObjectKind.User ? "Full name" : "Name");
        Check(AdminNewObjectRules.IsText(Optional(request.Description), AdminNewObjectRules.MaxDescriptionLength), "Description");
        Check(request.ManagedBy is null || request.Kind is AdminNewObjectKind.Group or AdminNewObjectKind.OrganizationalUnit or AdminNewObjectKind.Computer, "Managed by");
        Check(request.MemberOf is not { Count: > 0 } || request.Kind != AdminNewObjectKind.OrganizationalUnit, "Member of");
        Check(request.Members is not { Count: > 0 } || request.Kind == AdminNewObjectKind.Group, "Members");

        switch (request.Kind)
        {
            case AdminNewObjectKind.User when request.User is { } user:
                Check(AdminNewObjectRules.IsText(Optional(user.GivenName), AdminNewObjectRules.MaxPersonNameLength), "First name");
                Check(AdminNewObjectRules.IsText(Optional(user.Initials), AdminNewObjectRules.MaxInitialsLength), "Initials");
                Check(AdminNewObjectRules.IsText(Optional(user.Surname), AdminNewObjectRules.MaxPersonNameLength), "Last name");
                Check(Optional(user.GivenName) is not null || Optional(user.Surname) is not null, "First name");
                Check(user.DisplayName is { Length: > 0 } && AdminNewObjectRules.IsText(user.DisplayName, AdminNewObjectRules.MaxDisplayNameLength), "Display name");
                Check(AdminNewObjectRules.IsUpnPrefix(user.UpnPrefix) && AdminNewObjectRules.IsDomainName(user.UpnSuffix), "Sign-in name");
                Check(AdminNewObjectRules.IsSamAccountName(user.SamAccountName, AdminNewObjectRules.MaxUserSamLength), "Pre-Windows 2000 name");
                Check(Optional(user.Mail) is null || AdminNewObjectRules.IsMail(user.Mail), "Email");
                // Windows ignores "must change" while the password never expires, so asking for both can't be done.
                Check(!(user.MustChangePassword && user.PasswordNeverExpires), "Password options");
                break;
            case AdminNewObjectKind.Group when request.Group is { } group:
                Check(AdminNewObjectRules.IsSamAccountName(group.SamAccountName, AdminNewObjectRules.MaxGroupSamLength), "Pre-Windows 2000 name");
                Check(Enum.IsDefined(group.Scope), "Scope");
                Check(Optional(group.Mail) is null || AdminNewObjectRules.IsMail(group.Mail), "Email");
                break;
            case AdminNewObjectKind.Contact when request.Contact is { } contact:
                Check(AdminNewObjectRules.IsText(Optional(contact.GivenName), AdminNewObjectRules.MaxPersonNameLength), "First name");
                Check(AdminNewObjectRules.IsText(Optional(contact.Initials), AdminNewObjectRules.MaxInitialsLength), "Initials");
                Check(AdminNewObjectRules.IsText(Optional(contact.Surname), AdminNewObjectRules.MaxPersonNameLength), "Last name");
                Check(AdminNewObjectRules.IsText(Optional(contact.DisplayName), AdminNewObjectRules.MaxDisplayNameLength), "Display name");
                Check(Optional(contact.Mail) is null || AdminNewObjectRules.IsMail(contact.Mail), "Email");
                break;
            case AdminNewObjectKind.Computer when request.Computer is { } computer:
                Check(AdminNewObjectRules.IsComputerName(request.Name), "Name");
                Check(AdminNewObjectRules.IsComputerName(computer.SamAccountName), "Pre-Windows 2000 name");
                break;
        }

        return problems;
    }

    /// <summary>The new object's DN in <paramref name="parent"/>: OU=name for OUs, CN=name for everything else, escaped.</summary>
    public static string ChildDistinguishedName(AdminNewObjectKind kind, string name, string parent) =>
        $"{(kind == AdminNewObjectKind.OrganizationalUnit ? "OU" : "CN")}={RelativeDistinguishedName.EscapeValue(name)},{parent}";

    /// <summary>The sAMAccountName as stored: computers end in $; OUs and contacts have none.</summary>
    public static string? SamAccountName(AdminCreateRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return request.Kind switch
        {
            AdminNewObjectKind.User => request.User?.SamAccountName,
            AdminNewObjectKind.Group => request.Group?.SamAccountName,
            AdminNewObjectKind.Computer when request.Computer is { } computer => computer.SamAccountName.ToUpperInvariant() + "$",
            _ => null,
        };
    }

    public static string? UserPrincipalName(AdminCreateRequest request) =>
        request?.User is { } user ? $"{user.UpnPrefix}@{user.UpnSuffix}" : null;

    public static string? Mail(AdminCreateRequest request) => request?.Kind switch
    {
        AdminNewObjectKind.User => Optional(request.User?.Mail),
        AdminNewObjectKind.Group => Optional(request.Group?.Mail),
        AdminNewObjectKind.Contact => Optional(request.Contact?.Mail),
        _ => null,
    };

    /// <summary>groupType as Active Directory stores it (a signed 32-bit number): the scope bit, plus the security bit.</summary>
    public static int GroupType(AdminNewGroupScope scope, bool security)
    {
        var bits = scope switch
        {
            AdminNewGroupScope.Global => 0x2,
            AdminNewGroupScope.DomainLocal => 0x4,
            AdminNewGroupScope.Universal => 0x8,
            _ => throw new ArgumentOutOfRangeException(nameof(scope)),
        };
        return security ? unchecked((int)0x80000000) | bits : bits;
    }

    /// <summary>The userAccountControl a new user ends up with once its password is set.</summary>
    public static int FinalUserFlags(AdminNewUser user)
    {
        ArgumentNullException.ThrowIfNull(user);
        return FinalUserFlags(user.Disabled, user.PasswordNeverExpires);
    }

    /// <summary>The userAccountControl a new user ends up with once its password is set.</summary>
    public static int FinalUserFlags(bool disabled, bool passwordNeverExpires) =>
        NormalAccount | (disabled ? AccountDisabled : 0) | (passwordNeverExpires ? DontExpirePassword : 0);

    /// <summary>
    /// The LDAP add: the template's values first, then the wizard's own (so a description typed in the wizard wins), then
    /// the naming and account attributes, which a template can never set.
    /// </summary>
    public static AdminNewEntry Entry(
        AdminCreateRequest request, string distinguishedName, IEnumerable<KeyValuePair<string, string>> templateValues, string? managedBy, IReadOnlyList<string> members)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(templateValues);
        ArgumentNullException.ThrowIfNull(members);
        var values = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, value) in templateValues)
        {
            values[name] = [value];
        }

        void Set(string name, string? value)
        {
            if (Optional(value) is { } text)
            {
                values[name] = [text];
            }
        }

        Set("description", request.Description);
        Set("managedBy", managedBy);
        switch (request.Kind)
        {
            case AdminNewObjectKind.User:
                var user = request.User!;
                Set("givenName", user.GivenName);
                Set("initials", user.Initials);
                Set("sn", user.Surname);
                Set("displayName", user.DisplayName);
                Set("userPrincipalName", UserPrincipalName(request));
                Set("sAMAccountName", user.SamAccountName);
                Set("mail", user.Mail);
                Set("userAccountControl", NewUserFlags.ToString(CultureInfo.InvariantCulture));
                break;
            case AdminNewObjectKind.Group:
                var group = request.Group!;
                Set("sAMAccountName", group.SamAccountName);
                Set("groupType", GroupType(group.Scope, group.Security).ToString(CultureInfo.InvariantCulture));
                Set("mail", group.Mail);
                if (members.Count > 0)
                {
                    values["member"] = members;
                }

                break;
            case AdminNewObjectKind.Contact:
                var contact = request.Contact!;
                Set("givenName", contact.GivenName);
                Set("initials", contact.Initials);
                Set("sn", contact.Surname);
                Set("displayName", Optional(contact.DisplayName) ?? request.Name);
                Set("mail", contact.Mail);
                break;
            case AdminNewObjectKind.Computer:
                Set("sAMAccountName", SamAccountName(request));
                Set("userAccountControl", NewComputerFlags.ToString(CultureInfo.InvariantCulture));
                break;
        }

        return new AdminNewEntry(distinguishedName, AdminTemplates.ObjectClass(request.Kind), [.. values]);
    }

    /// <summary>The part of the request for its kind, or null when it's missing.</summary>
    private static object? Part(AdminCreateRequest request) => request.Kind switch
    {
        AdminNewObjectKind.User => request.User,
        AdminNewObjectKind.Group => request.Group,
        AdminNewObjectKind.OrganizationalUnit => request.Ou,
        AdminNewObjectKind.Contact => request.Contact,
        AdminNewObjectKind.Computer => request.Computer,
        _ => null,
    };

    /// <summary>Optional text: blank counts as not given.</summary>
    public static string? Optional(string? value) => string.IsNullOrEmpty(value) ? null : value;
}
