using System.ComponentModel.DataAnnotations;
using Ship.Core.Directory;

namespace Ship.Broker.Core.Family;

/// <summary>One named schedule in <see cref="FamilyPolicy.Schedules"/>: days and a window of whole hours, in the family's time zone.</summary>
/// <example>
/// <code>
/// { "Name": "School nights", "Days": "Sun-Thu", "From": "07:00", "To": "21:00" }
/// </code>
/// </example>
public sealed class FamilyScheduleSetting : IValidatableObject
{
    /// <summary>Shown to admins and parents. Default: "Schedule".</summary>
    [Display(Name = "Name", Description = "For example School nights or Weekends.", Order = 1)]
    [Required]
    [MaxLength(40)]
    public string Name { get; set; } = "Schedule";

    /// <summary>The days it applies to, such as <c>Sun-Thu</c>, <c>Fri,Sat</c> or <c>Mon-Fri</c>. Default: Mon-Fri.</summary>
    [Display(Name = "Days", Description = "Three-letter day names, single days or ranges, separated by commas: Sun-Thu, Fri,Sat or Mon-Fri.", Order = 2)]
    [Required]
    [MaxLength(64)]
    public string Days { get; set; } = "Mon-Fri";

    /// <summary>When sign-in starts being allowed, a whole hour (HH:00). Default: 07:00.</summary>
    [Display(Name = "From", Description = "A whole hour on a 24-hour clock, such as 07:00.", Order = 3)]
    [Required]
    [MaxLength(5)]
    public string From { get; set; } = "07:00";

    /// <summary>When it stops, a whole hour after <see cref="From"/> (24:00 is midnight). Default: 21:00.</summary>
    [Display(Name = "To", Description = "A whole hour after From, up to 24:00 (midnight). For hours past midnight, add a second schedule for the next day.", Order = 4)]
    [Required]
    [MaxLength(5)]
    public string To { get; set; } = "21:00";

    /// <summary>The window, or null when the settings don't describe one (validation says why).</summary>
    public ScheduleWindow? Window =>
        ScheduleHours.ParseDays(Days) is { } days && ScheduleHours.ParseHour(From) is { } from && from < 24 && ScheduleHours.ParseHour(To) is { } to && to > from
            ? new ScheduleWindow(days, from, to)
            : null;

    /// <summary>For example "Sun-Thu, 07:00 to 21:00".</summary>
    public string Describe() => Window is { } window ? $"{ScheduleHours.DescribeDays(window.Days)}, {From} to {To}" : Name;

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (ScheduleHours.ParseDays(Days) is null)
        {
            yield return new ValidationResult("Write the days as three-letter names or ranges, such as Sun-Thu or Fri,Sat.", [nameof(Days)]);
        }

        if (ScheduleHours.ParseHour(From) is not { } from || from > 23)
        {
            yield return new ValidationResult("Use a whole hour from 00:00 to 23:00, such as 07:00. logonHours only has whole hours.", [nameof(From)]);
        }
        else if (ScheduleHours.ParseHour(To) is not { } to || to <= from)
        {
            yield return new ValidationResult("Use a whole hour after From, up to 24:00.", [nameof(To)]);
        }
    }
}
