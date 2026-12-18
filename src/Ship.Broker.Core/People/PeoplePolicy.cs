using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.People;

/// <summary>
/// The <c>People</c> section of the broker policy (<c>policy.json</c> on the DC): whether signed-in users can search the
/// directory for colleagues, where, by what, and what they see. Every read runs as the signed-in user, so Active
/// Directory's own permissions still decide what each person can see; this only narrows it further.
/// </summary>
/// <example>
/// <code>
/// "People": {
///   "Enabled": true,
///   "SearchBases": [ "OU=Staff,DC=example,DC=com" ],
///   "SearchAttributes": [ "displayName", "givenName", "sn", "mail", "title", "department" ],
///   "ResultFields": [ { "Attribute": "title", "Label": "Job title" }, { "Attribute": "mail", "Label": "Email" } ],
///   "DetailFields": [ { "Attribute": "title", "Label": "Job title" }, { "Attribute": "mobile", "Label": "Mobile phone" } ],
///   "ShowPhotos": true,
///   "ShowOrgChart": true,
///   "ExcludeDisabled": true,
///   "ExcludeGroups": [ "Service Accounts" ],
///   "ExcludeOus": [ "OU=Service Accounts,DC=example,DC=com" ],
///   "MaxResults": 100,
///   "MinQueryLength": 2
/// }
/// </code>
/// </example>
[SettingsSection("People search", Description = "Let signed-in users find colleagues in the directory, with their contact details, photo and place in the org chart.", Order = 70)]
public sealed class PeoplePolicy
{
    public const string SectionName = "People";

    /// <summary>Turns people search on. Default: off.</summary>
    [Display(Name = "Turn on people search", Description = "Shows the People page to every signed-in user.", GroupName = "General", Order = 1)]
    public bool Enabled { get; set; }

    /// <summary>
    /// Distinguished names of the OUs (or containers) to search, sub-OUs included. People outside them are never shown,
    /// not even as someone's manager. Default: <c>[]</c>, the whole domain.
    /// </summary>
    [Display(Name = "Where to search", Description = "OUs to search, sub-OUs included. Leave empty for the whole domain.", GroupName = "Who appears", Order = 10)]
    [SettingEditor(SettingEditor.DistinguishedName)]
    public IReadOnlyList<string> SearchBases { get; set; } = [];

    /// <summary>
    /// Leave out disabled accounts. Default: on.
    /// </summary>
    [Display(Name = "Hide disabled accounts", GroupName = "Who appears", Order = 11)]
    public bool ExcludeDisabled { get; set; } = true;

    /// <summary>
    /// Groups (sAMAccountName or distinguished name) whose members, direct or nested, never appear, for example service
    /// accounts. If one can't be found, searches are refused rather than show its members. Default: <c>[]</c>.
    /// </summary>
    [Display(Name = "Hide members of these groups", Description = "For example a group of service accounts. Nested membership counts.", GroupName = "Who appears", Order = 12)]
    [SettingEditor(SettingEditor.Group)]
    public IReadOnlyList<string> ExcludeGroups { get; set; } = [];

    /// <summary>Distinguished names of OUs whose accounts, sub-OUs included, never appear. Default: <c>[]</c>.</summary>
    [Display(Name = "Hide accounts in these OUs", Description = "Sub-OUs included.", GroupName = "Who appears", Order = 13)]
    [SettingEditor(SettingEditor.DistinguishedName)]
    public IReadOnlyList<string> ExcludeOus { get; set; } = [];

    /// <summary>
    /// Attributes the search box matches (anywhere in the value). Default: <c>displayName</c>, <c>givenName</c>, <c>sn</c>,
    /// <c>mail</c>, <c>sAMAccountName</c>, <c>title</c>, <c>department</c>, <c>telephoneNumber</c> and <c>mobile</c>.
    /// </summary>
    [Display(Name = "Search by", Description = "Attributes the search box matches.", GroupName = "Searching", Order = 20)]
    [SettingEditor(SettingEditor.LdapAttribute)]
    public IReadOnlyList<string> SearchAttributes { get; set; } =
        ["displayName", "givenName", "sn", "mail", "sAMAccountName", "title", "department", "telephoneNumber", "mobile"];

    /// <summary>The fewest characters a search needs, so nobody lists the whole directory. Default: 2.</summary>
    [Display(Name = "Shortest search", Description = "The fewest characters someone has to type.", GroupName = "Searching", Order = 21)]
    [Range(1, 20)]
    public int MinQueryLength { get; set; } = 2;

    /// <summary>The most matches a search returns; people are asked to narrow down broader searches. Default: 100.</summary>
    [Display(Name = "Most results", Description = "Broader searches ask people to type more.", GroupName = "Searching", Order = 22)]
    [Range(1, 1000)]
    public int MaxResults { get; set; } = 100;

    /// <summary>
    /// What each search result shows under the name, in order. The name (displayName) is always shown. Default: job title,
    /// department, email and phone.
    /// </summary>
    [Display(Name = "In search results", Description = "Shown under each name, in this order.", GroupName = "What people see", Order = 30)]
    public IReadOnlyList<PeopleField> ResultFields { get; set; } =
    [
        PeopleField.Of("title", "Job title"),
        PeopleField.Of("department", "Department"),
        PeopleField.Of("mail", "Email"),
        PeopleField.Of("telephoneNumber", "Phone"),
    ];

    /// <summary>
    /// What a person's card shows, in order. Default: job title, department, company, office, email, phone and mobile phone.
    /// Group memberships are never shown.
    /// </summary>
    [Display(Name = "On a person's card", Description = "Shown on the card, in this order.", GroupName = "What people see", Order = 31)]
    public IReadOnlyList<PeopleField> DetailFields { get; set; } =
    [
        PeopleField.Of("title", "Job title"),
        PeopleField.Of("department", "Department"),
        PeopleField.Of("company", "Company"),
        PeopleField.Of("physicalDeliveryOfficeName", "Office"),
        PeopleField.Of("mail", "Email"),
        PeopleField.Of("telephoneNumber", "Phone"),
        PeopleField.Of("mobile", "Mobile phone"),
    ];

    /// <summary>Shows photos (thumbnailPhoto in lists, jpegPhoto on cards). Default: on.</summary>
    [Display(Name = "Show photos", GroupName = "What people see", Order = 32)]
    public bool ShowPhotos { get; set; } = true;

    /// <summary>Shows each person's manager chain up to the top, and their direct reports. Default: on.</summary>
    [Display(Name = "Show the org chart", Description = "Managers up to the top, and direct reports.", GroupName = "What people see", Order = 33)]
    public bool ShowOrgChart { get; set; } = true;
}
