using Ship.Channel;

namespace Ship.Portal.Components.Admin;

/// <summary>
/// A password policy being edited, in the units the form uses: ages in days, lockout times in minutes. A time the admin
/// leaves as it was shown keeps its exact stored value, so opening and saving a policy never changes what wasn't touched.
/// </summary>
internal sealed class PasswordSettingsDraft
{
    private readonly PasswordSettingsValues _original;

    public PasswordSettingsDraft(PasswordSettingsValues original)
    {
        ArgumentNullException.ThrowIfNull(original);
        _original = original;
        var settings = original.Settings;
        Precedence = original.Precedence;
        Description = original.Description;
        MinimumLength = settings.MinimumLength;
        ComplexityRequired = settings.ComplexityRequired;
        ReversibleEncryption = settings.ReversibleEncryption;
        HistoryLength = settings.HistoryLength;
        MinimumAgeDays = Days(settings.MinimumAge);
        NeverExpire = settings.MaximumAge is null;
        MaximumAgeDays = settings.MaximumAge is { } maximum ? Days(maximum) : 42;
        LockoutThreshold = settings.LockoutThreshold;
        UntilUnlocked = settings.LockoutDuration is null;
        LockoutDurationMinutes = settings.LockoutDuration is { } duration ? Minutes(duration) : 30;
        LockoutWindowMinutes = settings.LockoutObservationWindow is { } window ? Minutes(window) : 30;
    }

    /// <summary>What a new policy starts from: the domain's settings, or sensible ones when they can't be read.</summary>
    public static PasswordSettingsValues NewFrom(PasswordSettings? domain) =>
        new(10, null, domain is { } settings
            ? settings with { ReversibleEncryption = false, LockoutObservationWindow = settings.LockoutObservationWindow ?? TimeSpan.FromMinutes(30) }
            : new PasswordSettings(14, true, false, 24, TimeSpan.FromDays(1), TimeSpan.FromDays(365), 10, TimeSpan.FromMinutes(15), TimeSpan.FromMinutes(15)));

    public int Precedence { get; set; }

    public string? Description { get; set; }

    public int MinimumLength { get; set; }

    public bool ComplexityRequired { get; set; }

    public bool ReversibleEncryption { get; set; }

    public int HistoryLength { get; set; }

    public double MinimumAgeDays { get; set; }

    public bool NeverExpire { get; set; }

    public double MaximumAgeDays { get; set; }

    public int LockoutThreshold { get; set; }

    public bool UntilUnlocked { get; set; }

    public double LockoutDurationMinutes { get; set; }

    public double LockoutWindowMinutes { get; set; }

    /// <summary>The values as the broker takes them.</summary>
    public PasswordSettingsValues ToValues()
    {
        var original = _original.Settings;
        return new PasswordSettingsValues(
            Precedence,
            string.IsNullOrWhiteSpace(Description) ? null : Description.Trim(),
            new PasswordSettings(
                MinimumLength,
                ComplexityRequired,
                ReversibleEncryption,
                HistoryLength,
                Keep(original.MinimumAge, MinimumAgeDays, Days, TimeSpan.FromDays),
                NeverExpire ? null : Keep(original.MaximumAge, MaximumAgeDays, Days, TimeSpan.FromDays),
                LockoutThreshold,
                UntilUnlocked ? null : Keep(original.LockoutDuration, LockoutDurationMinutes, Minutes, TimeSpan.FromMinutes),
                Keep(original.LockoutObservationWindow, LockoutWindowMinutes, Minutes, TimeSpan.FromMinutes)));
    }

    private static TimeSpan Keep(TimeSpan? original, double shown, Func<TimeSpan, double> toUnits, Func<double, TimeSpan> fromUnits) =>
        original is { } value && toUnits(value) == shown ? value : Safe(shown, fromUnits);

    // A number the form allowed but TimeSpan can't hold becomes the largest one, which the broker then refuses as too long.
    private static TimeSpan Safe(double units, Func<double, TimeSpan> fromUnits)
    {
        try
        {
            return double.IsFinite(units) ? fromUnits(units) : TimeSpan.MaxValue;
        }
        catch (OverflowException)
        {
            return units < 0 ? TimeSpan.MinValue : TimeSpan.MaxValue;
        }
    }

    private static double Days(TimeSpan value) => Math.Round(value.TotalDays, 4);

    private static double Minutes(TimeSpan value) => Math.Round(value.TotalMinutes, 2);
}
