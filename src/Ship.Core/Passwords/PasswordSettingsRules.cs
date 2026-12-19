using Ship.Channel;

namespace Ship.Core.Passwords;

/// <summary>
/// The rules Active Directory applies to a fine-grained password policy (PSO), checked by the broker before it writes one
/// and by the portal as the admin types, so the message names the setting instead of a bare constraint violation. The
/// domain controller still checks them itself.
/// </summary>
public static class PasswordSettingsRules
{
    public const string Name = nameof(PasswordSettingsCreateRequest.Name);
    public const string Precedence = nameof(PasswordSettingsValues.Precedence);
    public const string Description = nameof(PasswordSettingsValues.Description);
    public const string MinimumLength = nameof(PasswordSettings.MinimumLength);
    public const string HistoryLength = nameof(PasswordSettings.HistoryLength);
    public const string MinimumAge = nameof(PasswordSettings.MinimumAge);
    public const string MaximumAge = nameof(PasswordSettings.MaximumAge);
    public const string LockoutThreshold = nameof(PasswordSettings.LockoutThreshold);
    public const string LockoutDuration = nameof(PasswordSettings.LockoutDuration);
    public const string LockoutObservationWindow = nameof(PasswordSettings.LockoutObservationWindow);

    /// <summary>Problems with a new policy's name, by field; empty when it's fine.</summary>
    public static IReadOnlyList<KeyValuePair<string, string>> CheckName(string? name)
    {
        var problems = new List<KeyValuePair<string, string>>();
        if (string.IsNullOrWhiteSpace(name))
        {
            problems.Add(new(Name, "Enter a name."));
        }
        else if (name.Length > PasswordSettingsCreateRequest.MaxNameLength)
        {
            problems.Add(new(Name, $"Use at most {PasswordSettingsCreateRequest.MaxNameLength} characters."));
        }
        else if (name != name.Trim() || name.Any(char.IsControl))
        {
            problems.Add(new(Name, "Remove the spaces at the start or end, and any line breaks or tabs."));
        }

        return problems;
    }

    /// <summary>Problems with the values, by field; empty when Active Directory would take them.</summary>
    public static IReadOnlyList<KeyValuePair<string, string>> Check(PasswordSettingsValues? values)
    {
        var problems = new List<KeyValuePair<string, string>>();
        void Add(string field, string message) => problems.Add(new(field, message));
        if (values?.Settings is not { } settings)
        {
            Add(MinimumLength, "Fill in the settings.");
            return problems;
        }

        if (values.Precedence < 1)
        {
            Add(Precedence, "Use 1 or more. When several policies apply to someone, the lowest number wins.");
        }

        if (values.Description is { } description && (description.Length > PasswordSettingsValues.MaxDescriptionLength || description.Any(char.IsControl)))
        {
            Add(Description, $"Use one line of at most {PasswordSettingsValues.MaxDescriptionLength} characters.");
        }

        if (settings.MinimumLength is < 0 or > PasswordSettings.MaxLength)
        {
            Add(MinimumLength, $"Use 0 to {PasswordSettings.MaxLength} characters.");
        }

        if (settings.HistoryLength is < 0 or > PasswordSettings.MaxHistory)
        {
            Add(HistoryLength, $"Use 0 to {PasswordSettings.MaxHistory} passwords.");
        }

        if (settings.LockoutThreshold is < 0 or > PasswordSettings.MaxLockoutThreshold)
        {
            Add(LockoutThreshold, $"Use 0 (never lock) to {PasswordSettings.MaxLockoutThreshold}.");
        }

        if (!InRange(settings.MinimumAge))
        {
            Add(MinimumAge, "Use 0 or more, up to 100 years.");
        }

        if (settings.MaximumAge is { } maximum && (maximum <= TimeSpan.Zero || !InRange(maximum)))
        {
            Add(MaximumAge, "Use more than 0, up to 100 years, or let passwords never expire.");
        }
        else if (settings.MaximumAge is { } max && InRange(settings.MinimumAge) && settings.MinimumAge >= max)
        {
            Add(MinimumAge, "The minimum age must be shorter than the maximum age.");
        }

        if (settings.LockoutObservationWindow is not { } window || window < TimeSpan.FromSeconds(1) || !InRange(window))
        {
            Add(LockoutObservationWindow, "Use at least 1 second, up to 100 years.");
        }
        else if (settings.LockoutDuration is { } duration && (duration < window || !InRange(duration)))
        {
            Add(LockoutDuration, "A lockout must last at least as long as failed sign-ins are counted, up to 100 years, or until an admin unlocks the account.");
        }

        return problems;
    }

    private static bool InRange(TimeSpan value) => value >= TimeSpan.Zero && value <= PasswordSettings.MaxInterval;
}
