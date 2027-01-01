using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;
using Ship.Channel;

using Ship.Broker.Core.Sessions;

namespace Ship.Broker.Core.Family;

/// <summary>Which attribute links a kid's account to their parents.</summary>
public enum FamilyParentLink
{
    /// <summary><c>manager</c>: one parent per kid, as ADUC's Organization tab shows it.</summary>
    Manager,

    /// <summary><c>secretary</c>: a list, so a kid can have more than one parent.</summary>
    Secretary,
}

/// <summary>How the New kid wizard suggests a username.</summary>
public enum FamilyUsernameScheme
{
    /// <summary>emma.langley</summary>
    FirstDotLast,

    /// <summary>emmalangley</summary>
    FirstLast,

    /// <summary>emma</summary>
    First,
}

/// <summary>
/// The <c>Family</c> section of the broker policy: kids' accounts for a household. Admins get a Family page in the console
/// (creating kids from a template, linking them to their parents, schedules); with <see cref="ParentsCanManage"/>, parents
/// get My family for the kids that name them in <see cref="ParentAttribute"/> and are inside <see cref="KidOus"/>. Every
/// change a parent makes runs as the parent (S4U), so Active Directory's delegation decides (Delegate control's Family
/// preset grants exactly what's needed); SHIP only narrows it. The optional bedtime switch is the one part that uses the
/// broker's own rights, and only inside <see cref="KidOus"/>.
/// </summary>
/// <example>
/// <code>
/// "Family": {
///   "Enabled": true,
///   "KidOus": [ "OU=Kids,OU=Family,DC=example,DC=com" ],
///   "ParentsCanManage": true,
///   "Template": "Kid",
///   "PasswordPolicy": "Kids",
///   "Schedules": [
///     { "Name": "School nights", "Days": "Sun-Thu", "From": "07:00", "To": "21:00" },
///     { "Name": "Weekends", "Days": "Fri,Sat", "From": "08:00", "To": "22:00" }
///   ]
/// }
/// </code>
/// </example>
[SettingsSection("Family accounts", Description = "Kids' accounts: where they live, who their parents are, what parents may do from My family, and the schedules that decide when kids can sign in.", Order = 22)]
public sealed class FamilyPolicy : IValidatableObject, IEveryTimeAge
{
    public const string SectionName = "Family";

    /// <summary>Turns family accounts on: the console's Family page, and My family for parents. Default: off.</summary>
    [Display(Name = "Turn on family accounts", Description = "Adds a Family page to the directory admin console, and My family for parents when they may manage their kids.", GroupName = "Family", Order = 10)]
    public bool Enabled { get; set; }

    /// <summary>The OUs (sub-OUs included) kids' accounts live in. Nothing outside them is ever treated as a kid. Default: none.</summary>
    [Display(Name = "Kids' OUs", Description = "Sub-OUs included. Parents can only ever act on accounts in here, and so can the bedtime switch. Keep parents and admins out of these OUs.", GroupName = "Family", Order = 20)]
    [SettingEditor(SettingEditor.DistinguishedName)]
    [MaxLength(10)]
    public IReadOnlyList<string> KidOus { get; set; } = [];

    /// <summary>The attribute naming a kid's parents. Default: Manager.</summary>
    [Display(Name = "Parent link", Description = "Manager links one parent (the Organization tab's manager). Secretary is a list, so a kid can have more than one parent.", GroupName = "Family", Order = 30)]
    public FamilyParentLink ParentAttribute { get; set; } = FamilyParentLink.Manager;

    /// <summary>Lets parents manage their own kids from My family. Default: off.</summary>
    [Display(Name = "Parents can manage their kids", Description = "Parents see My family: their kids' last sign-in, setting a new password, pausing the account and granting more time. Each change runs as the parent, so give the parents' group the Family preset with Delegate control on the kids' OUs.", GroupName = "Parents", Order = 40)]
    public bool ParentsCanManage { get; set; }

    /// <summary>Setting a kid's password needs a sign-in at most this old. Default: 15 minutes.</summary>
    [Display(Name = "Recent sign-in for passwords", Description = "A parent setting a kid's password must have confirmed at most this long ago (1 minute to 8 hours). Only matters while its group is set to Every time, and only below 5 minutes: a confirm then counts for one action, or for 5 minutes if unused, whichever is shorter.", GroupName = "Parents", Order = 50)]
    [Range(typeof(TimeSpan), "00:01:00", "08:00:00", ErrorMessage = "Choose between 1 minute and 8 hours.")]
    public TimeSpan MaxSignInAge { get; set; } = TimeSpan.FromMinutes(15);

    TimeSpan IEveryTimeAge.EveryTimeAge { get => MaxSignInAge; set => MaxSignInAge = value; }

    /// <summary>The longest extension granted at once. Default: 3 hours.</summary>
    [Display(Name = "Longest extension", Description = "\"30 more minutes\" or \"until 22:00 tonight\": the most a parent may add at once (15 minutes to 12 hours). It's taken back automatically when it ends.", GroupName = "Parents", Order = 60)]
    [Range(typeof(TimeSpan), "00:15:00", "12:00:00", ErrorMessage = "Choose between 15 minutes and 12 hours.")]
    public TimeSpan MaxExtension { get; set; } = TimeSpan.FromHours(3);

    /// <summary>The object template (from Object templates) the New kid wizard uses. Default: none.</summary>
    [Display(Name = "Template for new kids", Description = "A user template from Object templates: its OU (inside the kids' OUs), groups and other values. Leave empty to pick the OU each time.", GroupName = "New kids", Order = 70)]
    [MaxLength(64)]
    public string? Template { get; set; }

    /// <summary>How the New kid wizard suggests usernames. Default: FirstDotLast.</summary>
    [Display(Name = "Usernames", Description = "How the New kid wizard suggests a username: first.last, firstlast or just the first name.", GroupName = "New kids", Order = 80)]
    public FamilyUsernameScheme UsernameScheme { get; set; } = FamilyUsernameScheme.FirstDotLast;

    /// <summary>The name of the kids' fine-grained password policy. Default: Kids.</summary>
    [Display(Name = "Kids' password policy", Description = "The fine-grained password policy for kids, by name. With one in place, simpler rules (such as a passphrase without complexity) work. The Family page offers to create it.", GroupName = "New kids", Order = 90)]
    [MaxLength(64)]
    public string? PasswordPolicy { get; set; } = "Kids";

    /// <summary>The named schedules admins apply to kids' sign-in hours. Default: School nights and Weekends.</summary>
    [Display(Name = "Schedules", Description = "Named windows of sign-in hours, in the time zone below. A kid can have several (for example School nights and Weekends); the hours they allow add up.", GroupName = "Schedules", Order = 100)]
    [MaxLength(FamilyScheduleRequest.MaxSchedules)]
    public IReadOnlyList<FamilyScheduleSetting> Schedules { get; set; } =
    [
        new() { Name = "School nights", Days = "Sun-Thu", From = "07:00", To = "21:00" },
        new() { Name = "Weekends", Days = "Fri,Sat", From = "08:00", To = "22:00" },
    ];

    /// <summary>The time zone schedules are written in (Windows or IANA name). Default: the domain controller's.</summary>
    [Display(Name = "Time zone", Description = "Such as Central Standard Time or America/Chicago. Empty uses the domain controller's. Active Directory keeps sign-in hours in UTC, so SHIP writes them again when daylight saving time starts or ends.", GroupName = "Schedules", Order = 110)]
    [MaxLength(64)]
    public string? TimeZone { get; set; }

    /// <summary>
    /// Lets admins turn on bedtime for a kid: the broker disables their account when their hours end and enables it when
    /// they start, for apps that don't follow sign-in hours. Uses the broker's own rights, only inside <see cref="KidOus"/>.
    /// Default: off.
    /// </summary>
    [Display(Name = "Allow bedtime", Description = "For apps that ignore sign-in hours: the broker disables a kid's account when their hours end and enables it again when they start. It uses the broker's own rights, only on accounts in the kids' OUs that it disabled itself, never on protected or admin accounts.", GroupName = "Schedules", Order = 120)]
    public bool Bedtime { get; set; }

    /// <summary><see cref="KidOus"/>, trimmed and without duplicates.</summary>
    public IReadOnlyList<string> Ous =>
        [.. KidOus.Where(value => !string.IsNullOrWhiteSpace(value)).Select(value => value.Trim()).Distinct(StringComparer.OrdinalIgnoreCase)];

    /// <summary>The LDAP name of <see cref="ParentAttribute"/>.</summary>
    public string ParentAttributeName => ParentAttribute == FamilyParentLink.Secretary ? "secretary" : "manager";

    /// <summary>The schedule with this name, or null.</summary>
    public FamilyScheduleSetting? Schedule(string name) =>
        Schedules.FirstOrDefault(schedule => schedule is not null && string.Equals(schedule.Name.Trim(), name.Trim(), StringComparison.OrdinalIgnoreCase));

    /// <summary>The time zone schedules use, or null when <see cref="TimeZone"/> names none this machine knows.</summary>
    public TimeZoneInfo? Zone(TimeZoneInfo local)
    {
        ArgumentNullException.ThrowIfNull(local);
        if (string.IsNullOrWhiteSpace(TimeZone))
        {
            return local;
        }

        try
        {
            return TimeZoneInfo.FindSystemTimeZoneById(TimeZone.Trim());
        }
        catch (Exception ex) when (ex is TimeZoneNotFoundException or InvalidTimeZoneException)
        {
            return null;
        }
    }

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (KidOus.FirstOrDefault(value => !LooksLikeOu(value)) is { } wrong)
        {
            yield return new ValidationResult($"\"{wrong}\" isn't an OU's distinguished name, such as OU=Kids,DC=example,DC=com.", [nameof(KidOus)]);
        }

        if (Enabled && Ous.Count == 0)
        {
            yield return new ValidationResult("List the OUs kids' accounts are in.", [nameof(KidOus)]);
        }

        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var schedule in Schedules)
        {
            if (schedule is null)
            {
                yield return new ValidationResult("Remove the empty schedule.", [nameof(Schedules)]);
                yield break;
            }

            if (!names.Add(schedule.Name.Trim()))
            {
                yield return new ValidationResult($"There are two schedules called \"{schedule.Name.Trim()}\". Give each one its own name.", [nameof(Schedules)]);
                yield break;
            }
        }

        if (Zone(TimeZoneInfo.Utc) is null)
        {
            yield return new ValidationResult($"\"{TimeZone}\" isn't a time zone this server knows. Use a name such as Central Standard Time or America/Chicago.", [nameof(TimeZone)]);
        }

        if (Template is { } template && (string.IsNullOrWhiteSpace(template) || template.Any(char.IsControl)))
        {
            yield return new ValidationResult("Enter a template's name, or leave it empty.", [nameof(Template)]);
        }

        if (PasswordPolicy is { } pso && (string.IsNullOrWhiteSpace(pso) || pso.Any(char.IsControl) || pso.IndexOfAny(['*', '(', ')', '\\', ',', '=', '+', '<', '>', ';', '"', '#']) >= 0))
        {
            yield return new ValidationResult("Enter a password policy's name (no commas, equals signs or brackets), or leave it empty.", [nameof(PasswordPolicy)]);
        }
    }

    private static bool LooksLikeOu(string? value) =>
        value is not null && value.Trim() is { Length: > 3 and <= 1024 } dn && dn.StartsWith("OU=", StringComparison.OrdinalIgnoreCase) && !dn.Any(char.IsControl) &&
        dn.Contains("DC=", StringComparison.OrdinalIgnoreCase);
}
