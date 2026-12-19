using System.Globalization;
using Ship.Channel;
using Ship.Core.Passwords;

namespace Ship.Portal.Components.Admin;

/// <summary>How password policy settings read on the Password policies pages and in their review, so every place says them the same way.</summary>
internal static class PasswordSettingsUi
{
    /// <summary>A length of time in the largest units that fit, like "42 days", "1 day 12 hours" or "30 minutes".</summary>
    public static string Duration(TimeSpan value)
    {
        if (value <= TimeSpan.Zero)
        {
            return "None";
        }

        var parts = new List<string>();
        void Add(int count, string unit)
        {
            if (count > 0 && parts.Count < 2)
            {
                parts.Add($"{count.ToString(CultureInfo.InvariantCulture)} {unit}{(count == 1 ? string.Empty : "s")}");
            }
        }

        Add(value.Days, "day");
        Add(value.Hours, "hour");
        Add(value.Minutes, "minute");
        Add(value.Seconds, "second");
        return parts.Count > 0 ? string.Join(" ", parts) : "Less than a second";
    }

    public static string MinimumLength(int length) => length == 0 ? "None" : $"{length} characters";

    public static string Complexity(bool required) => required ? "Required" : "Not required";

    public static string ReversibleEncryption(bool on) => on ? "On (unsafe)" : "Off";

    public static string History(int count) => count == 0 ? "None" : count == 1 ? "The last password" : $"The last {count} passwords";

    public static string MaximumAge(TimeSpan? age) => age is { } value ? Duration(value) : "Never expire";

    public static string Lockout(int threshold) => threshold == 0 ? "Never locks" : threshold == 1 ? "After 1 failed sign-in" : $"After {threshold} failed sign-ins";

    public static string LockoutDuration(TimeSpan? duration) => duration is { } value ? Duration(value) : "Until an admin unlocks it";

    public static string LockoutWindow(TimeSpan? window) => window is { } value ? Duration(value) : "No limit";

    /// <summary>Every setting as label and value, in the order the pages show them.</summary>
    public static IReadOnlyList<(string Label, string Value)> Rows(PasswordSettings settings) =>
    [
        ("Minimum length", MinimumLength(settings.MinimumLength)),
        ("Complexity", Complexity(settings.ComplexityRequired)),
        ("Password history", History(settings.HistoryLength)),
        ("Minimum age", Duration(settings.MinimumAge)),
        ("Maximum age", MaximumAge(settings.MaximumAge)),
        ("Reversible encryption", ReversibleEncryption(settings.ReversibleEncryption)),
        ("Lockout", Lockout(settings.LockoutThreshold)),
        ("Lockout lasts", LockoutDuration(settings.LockoutDuration)),
        ("Failed sign-ins counted for", LockoutWindow(settings.LockoutObservationWindow)),
    ];

    /// <summary>
    /// What changes between <paramref name="before"/> and <paramref name="after"/>, one line each, marked when it makes
    /// passwords easier to attack (the same changes the broker warns about in its event log).
    /// </summary>
    public static IReadOnlyList<(string Text, bool Warning)> Changes(PasswordSettingsValues before, PasswordSettingsValues after)
    {
        var lines = new List<(string, bool)>();
        void Line<T>(string label, T old, T now, Func<T, string> describe, bool weaker = false)
        {
            if (!EqualityComparer<T>.Default.Equals(old, now))
            {
                lines.Add(($"{label}: {describe(old)} → {describe(now)}", weaker));
            }
        }

        var (b, a) = (before.Settings, after.Settings);
        Line("Precedence", before.Precedence, after.Precedence, value => value.ToString(CultureInfo.InvariantCulture));
        Line("Description", Clean(before.Description), Clean(after.Description), value => value is null ? "none" : $"\u201c{value}\u201d");
        Line("Minimum length", b.MinimumLength, a.MinimumLength, MinimumLength, a.MinimumLength < b.MinimumLength);
        Line("Complexity", b.ComplexityRequired, a.ComplexityRequired, Complexity, b.ComplexityRequired && !a.ComplexityRequired);
        Line("Password history", b.HistoryLength, a.HistoryLength, History, a.HistoryLength < b.HistoryLength);
        Line("Minimum age", b.MinimumAge, a.MinimumAge, Duration);
        Line("Maximum age", b.MaximumAge, a.MaximumAge, MaximumAge, b.MaximumAge is { } max && (a.MaximumAge is null || a.MaximumAge > max));
        Line("Reversible encryption", b.ReversibleEncryption, a.ReversibleEncryption, ReversibleEncryption, a.ReversibleEncryption);
        Line("Lockout", b.LockoutThreshold, a.LockoutThreshold, Lockout,
            b.LockoutThreshold > 0 && (a.LockoutThreshold == 0 || a.LockoutThreshold > b.LockoutThreshold));
        Line("Lockout lasts", b.LockoutDuration, a.LockoutDuration, LockoutDuration);
        Line("Failed sign-ins counted for", b.LockoutObservationWindow, a.LockoutObservationWindow, LockoutWindow);
        return lines;
    }

    public static string Href(Guid id) => $"/admin/password-policies/{id:D}";

    /// <summary>
    /// What the review refuses, by field: a new policy's name (when <paramref name="editing"/> is null) and the values, except
    /// a description left as the policy had it. One written elsewhere (in ADAC, on several lines, say) doesn't stop a change
    /// to the settings, as the broker allows.
    /// </summary>
    public static IReadOnlyList<KeyValuePair<string, string>> ReviewProblems(PasswordSettingsValues? editing, string? name, PasswordSettingsValues wanted)
    {
        var keptDescription = editing is not null && Clean(editing.Description) == Clean(wanted.Description);
        return
        [
            .. editing is null ? PasswordSettingsRules.CheckName(name) : [],
            .. PasswordSettingsRules.Check(wanted).Where(problem => !keptDescription || problem.Key != PasswordSettingsRules.Description),
        ];
    }

    private static string? Clean(string? text) => string.IsNullOrWhiteSpace(text) ? null : text.Trim();
}
