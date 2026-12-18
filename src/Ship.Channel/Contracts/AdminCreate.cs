namespace Ship.Channel;

/// <summary>
/// Creating users, groups, OUs, contacts and computer accounts in the directory admin console, with optional templates from
/// the broker policy. Like the rest of the console, every call takes the admin's session and runs as the admin (S4U), and
/// containers, groups and members are named by objectGUID only.
/// </summary>
public static class AdminCreateOperations
{
    /// <summary>
    /// <see cref="AdminCreateOptionsRequest"/> → <see cref="AdminCreateOptions"/>: what the wizard offers for one kind of
    /// object: the container, the templates (checked now), and for users the forest's UPN suffixes.
    /// </summary>
    public const string Options = "admin.create.options";

    /// <summary>
    /// <see cref="AdminNameCheckRequest"/> → <see cref="AdminNameCheck"/>: which of the names typed so far are already taken,
    /// without creating anything.
    /// </summary>
    public const string CheckNames = "admin.create.checkNames";

    /// <summary><see cref="AdminCreateRequest"/> → <see cref="AdminCreateResult"/>. Users need a recent sign-in, like a password reset.</summary>
    public const string Create = "admin.create.object";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values for creating objects. The console's own codes (<see cref="AdminErrorCodes"/>) apply too.</summary>
public static class AdminCreateErrorCodes
{
    /// <summary>A name is already in use (the message says which). Nothing was created.</summary>
    public const string NameTaken = "admin_create_name_taken";

    /// <summary>Some fields are missing or don't fit (the message names them). Nothing was created.</summary>
    public const string InvalidFields = "admin_create_invalid_fields";

    /// <summary>The template can't be used now (it names an OU, group or attribute that doesn't work). Nothing was created.</summary>
    public const string TemplateUnusable = "admin_create_template_unusable";

    /// <summary>The chosen container can't hold this kind of object (for example an OU inside a container, or anything in System).</summary>
    public const string WrongContainer = "admin_create_wrong_container";

    /// <summary>The object was created, but a later step failed and it couldn't be removed again. The message names it.</summary>
    public const string LeftBehind = "admin_create_left_behind";
}

/// <summary>The kinds of object the console creates.</summary>
public enum AdminNewObjectKind
{
    User,
    Group,
    OrganizationalUnit,
    Contact,
    Computer,
}

/// <summary>A new group's scope, as ADUC offers it.</summary>
public enum AdminNewGroupScope
{
    Global,
    DomainLocal,
    Universal,
}

/// <summary>Payload of <see cref="AdminCreateOperations.Options"/>.</summary>
/// <param name="Parent">The container the wizard was opened from (objectGUID), if any.</param>
public sealed record AdminCreateOptionsRequest(SessionRequest Session, AdminNewObjectKind Kind, string? Parent = null);

/// <summary>What the wizard offers for one kind of object.</summary>
/// <param name="Parent">The container asked for, when it exists and can hold the object.</param>
/// <param name="ParentProblem">Why the container asked for can't hold the object; the wizard asks for another.</param>
/// <param name="UpnSuffixes">For users: the AD DNS domain first, then the forest's other UPN suffixes.</param>
/// <param name="TemplatesUnavailable">The <c>AdminTemplates</c> settings can't be used right now, so no template is offered.</param>
public sealed record AdminCreateOptions(
    AdminNewObjectKind Kind,
    AdminObjectSummary? Parent,
    string? ParentProblem,
    IReadOnlyList<string> UpnSuffixes,
    IReadOnlyList<AdminTemplateInfo> Templates,
    bool TemplatesUnavailable = false);

/// <summary>A template for one kind of object, as the broker resolved it just now.</summary>
/// <param name="DefaultContainer">Where objects made from it go unless the admin picks another container; null when it names none.</param>
/// <param name="Problem">Why it can't be used right now (an OU or group that doesn't resolve, an attribute that doesn't fit); null when it can.</param>
/// <param name="Attributes">Values it sets on every object made from it.</param>
/// <param name="Groups">Groups objects made from it join.</param>
public sealed record AdminTemplateInfo(
    string Name,
    AdminObjectSummary? DefaultContainer,
    string? Problem,
    IReadOnlyList<AdminTemplateValue> Attributes,
    IReadOnlyList<AdminObjectSummary> Groups,
    string? UpnSuffix = null,
    bool MustChangePassword = true,
    bool PasswordNeverExpires = false,
    bool Disabled = false,
    AdminNewGroupScope GroupScope = AdminNewGroupScope.Global,
    bool SecurityGroup = true);

public sealed record AdminTemplateValue(string Attribute, string Value);

/// <summary>
/// Payload of <see cref="AdminCreateOperations.Create"/>. <see cref="Name"/> is the object's name in its container (cn, or ou
/// for OUs); the part for its kind (<see cref="User"/>, <see cref="Group"/>, ...) must be set and match <see cref="Kind"/>.
/// </summary>
/// <param name="Parent">The container's objectGUID.</param>
/// <param name="Template">A template's name from the <c>AdminTemplates</c> settings: its attributes are set too, after the broker checks them again.</param>
/// <param name="ManagedBy">objectGUID of who manages it (groups, OUs and computers).</param>
/// <param name="MemberOf">objectGUIDs of groups the new object joins (not OUs).</param>
/// <param name="Members">objectGUIDs of a new group's first members.</param>
public sealed record AdminCreateRequest(
    SessionRequest Session,
    AdminNewObjectKind Kind,
    string Parent,
    string Name,
    string? Template = null,
    string? Description = null,
    string? ManagedBy = null,
    AdminNewUser? User = null,
    AdminNewGroup? Group = null,
    AdminNewOu? Ou = null,
    AdminNewContact? Contact = null,
    AdminNewComputer? Computer = null,
    IReadOnlyList<string>? MemberOf = null,
    IReadOnlyList<string>? Members = null)
{
    public const int MaxGroups = 50;
    public const int MaxMembers = 100;

    public override string ToString() =>
        $"{nameof(AdminCreateRequest)} {{ Kind = {Kind}, Parent = {Parent}, Name = {Name}, Template = {Template}, MemberOf = {MemberOf?.Count ?? 0}, Members = {Members?.Count ?? 0} }}";
}

/// <summary>A new user. The password is set after the account exists, and it's enabled only once that worked.</summary>
/// <param name="UpnPrefix">The part of the sign-in name (userPrincipalName) before the @.</param>
/// <param name="UpnSuffix">One of <see cref="AdminCreateOptions.UpnSuffixes"/>.</param>
/// <param name="SamAccountName">The pre-Windows 2000 sign-in name.</param>
/// <param name="AcceptPasswordProblems">
/// After a <see cref="PasswordQualityErrorCodes.Warning"/>: the problem codes the admin was shown and chose to accept, as
/// for <see cref="AdminPasswordResetRequest.AcceptProblems"/>.
/// </param>
public sealed record AdminNewUser(
    string? GivenName,
    string? Initials,
    string? Surname,
    string DisplayName,
    string UpnPrefix,
    string UpnSuffix,
    string SamAccountName,
    string? Mail,
    string Password,
    bool MustChangePassword,
    bool PasswordNeverExpires,
    bool Disabled,
    IReadOnlyList<string>? AcceptPasswordProblems = null)
{
    public override string ToString() =>
        $"{nameof(AdminNewUser)} {{ SamAccountName = {SamAccountName}, UserPrincipalName = {UpnPrefix}@{UpnSuffix}, MustChangePassword = {MustChangePassword}, PasswordNeverExpires = {PasswordNeverExpires}, Disabled = {Disabled}, AcceptPasswordProblems = {string.Join(", ", AcceptPasswordProblems ?? [])} }}";
}

/// <param name="Security">Security group (true) or distribution group (false).</param>
public sealed record AdminNewGroup(string SamAccountName, AdminNewGroupScope Scope, bool Security, string? Mail = null);

/// <param name="ProtectFromAccidentalDeletion">Adds the entry ADUC adds: Everyone is denied deleting the OU and its subtree.</param>
public sealed record AdminNewOu(bool ProtectFromAccidentalDeletion = true);

public sealed record AdminNewContact(string? GivenName, string? Initials, string? Surname, string? DisplayName, string? Mail);

/// <summary>A computer account created ahead of joining the computer to the domain.</summary>
/// <param name="SamAccountName">The pre-Windows 2000 name, without the trailing $.</param>
public sealed record AdminNewComputer(string SamAccountName);

/// <summary>Payload of <see cref="AdminCreateOperations.CheckNames"/>. Leave out names that aren't typed yet.</summary>
/// <param name="Parent">The container (objectGUID), for checking the name inside it.</param>
public sealed record AdminNameCheckRequest(
    SessionRequest Session,
    AdminNewObjectKind Kind,
    string? Parent = null,
    string? Name = null,
    string? SamAccountName = null,
    string? UserPrincipalName = null,
    string? Mail = null);

/// <summary>Which names are taken. Only the field is named, never the object holding it.</summary>
public sealed record AdminNameCheck(IReadOnlyList<AdminNameClash> Clashes);

/// <param name="Field">The request field: <c>name</c>, <c>samAccountName</c>, <c>userPrincipalName</c> or <c>mail</c>.</param>
public sealed record AdminNameClash(string Field, string Message);

/// <summary>What was created.</summary>
/// <param name="Groups">Each group it was to join, and whether that worked. The object stays even when a group refused it.</param>
/// <param name="Notes">Anything the admin should know, such as protection that couldn't be added.</param>
public sealed record AdminCreateResult(AdminObjectSummary Created, IReadOnlyList<AdminMembershipOutcome> Groups, IReadOnlyList<string> Notes);
