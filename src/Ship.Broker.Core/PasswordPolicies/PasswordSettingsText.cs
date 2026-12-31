using System.Globalization;
using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.PasswordPolicies;

/// <summary>
/// Fine-grained password policies (msDS-PasswordSettings) and the domain's password settings as Active Directory stores
/// them, and back. Reading is strict: a setting that's missing, isn't a number or TRUE/FALSE, or is out of its range makes
/// the whole set unreadable (null), never a default. Ages and durations are negative 100 ns intervals; the most negative
/// value means "never".
/// </summary>
public static class PasswordSettingsText
{
    public const string ObjectClass = "msDS-PasswordSettings";
    public const string ContainerClass = "msDS-PasswordSettingsContainer";
    public const string Precedence = "msDS-PasswordSettingsPrecedence";
    public const string ReversibleEncryption = "msDS-PasswordReversibleEncryptionEnabled";
    public const string HistoryLength = "msDS-PasswordHistoryLength";
    public const string Complexity = "msDS-PasswordComplexityEnabled";
    public const string MinimumLength = "msDS-MinimumPasswordLength";
    public const string MinimumAge = "msDS-MinimumPasswordAge";
    public const string MaximumAge = "msDS-MaximumPasswordAge";
    public const string LockoutThreshold = "msDS-LockoutThreshold";
    public const string LockoutObservationWindow = "msDS-LockoutObservationWindow";
    public const string LockoutDuration = "msDS-LockoutDuration";
    public const string AppliesTo = "msDS-PSOAppliesTo";
    public const string Resultant = "msDS-ResultantPSO";
    public const string Description = "description";

    // pwdProperties on the domain: DOMAIN_PASSWORD_COMPLEX and DOMAIN_PASSWORD_STORE_CLEARTEXT.
    private const long DomainComplex = 0x1;
    private const long DomainStoreCleartext = 0x10;

    /// <summary>Every setting of a PSO, precedence included, in the order the audit log names them.</summary>
    public static IReadOnlyList<string> SettingAttributes { get; } =
    [
        Precedence, MinimumLength, Complexity, ReversibleEncryption, HistoryLength, MinimumAge, MaximumAge, LockoutThreshold,
        LockoutDuration, LockoutObservationWindow,
    ];

    /// <summary>What the change-password checklist and the reset dialog need from a PSO.</summary>
    public static IReadOnlyList<string> PasswordRuleAttributes { get; } = ["objectClass", "name", MinimumLength, Complexity, HistoryLength, MinimumAge, MaximumAge];

    /// <summary>The domain object's password and lockout settings (written there by the Default Domain Policy).</summary>
    public static IReadOnlyList<string> DomainAttributes { get; } =
        ["minPwdLength", "pwdProperties", "pwdHistoryLength", "minPwdAge", "maxPwdAge", "lockoutThreshold", "lockoutDuration", "lockOutObservationWindow"];

    /// <summary>How the audit log and the review name each setting.</summary>
    public static string Describe(string attribute) => attribute switch
    {
        Precedence => "precedence",
        MinimumLength => "minimum length",
        Complexity => "complexity",
        ReversibleEncryption => "reversible encryption",
        HistoryLength => "password history",
        MinimumAge => "minimum age",
        MaximumAge => "maximum age",
        LockoutThreshold => "lockout threshold",
        LockoutDuration => "lockout duration",
        LockoutObservationWindow => "lockout reset time",
        Description => "description",
        _ => attribute,
    };

    public static bool IsPasswordSettings(AdminEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return entry.Texts("objectClass").Contains(ObjectClass, StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>A PSO's precedence; null when it's missing or not above 0.</summary>
    public static int? PrecedenceOf(AdminEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return Integer(entry, Precedence, 1, int.MaxValue);
    }

    /// <summary>A PSO's settings; null when any of them can't be read.</summary>
    public static PasswordSettings? FromPasswordSettings(AdminEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (Integer(entry, MinimumLength, 0, PasswordSettings.MaxLength) is not { } length ||
            Boolean(entry, Complexity) is not { } complexity ||
            Boolean(entry, ReversibleEncryption) is not { } reversible ||
            Integer(entry, HistoryLength, 0, PasswordSettings.MaxHistory) is not { } history ||
            Interval(entry, MinimumAge) is not (true, { } minimumAge) ||
            Interval(entry, MaximumAge) is not (true, var maximumAge) ||
            Integer(entry, LockoutThreshold, 0, PasswordSettings.MaxLockoutThreshold) is not { } threshold ||
            Interval(entry, LockoutDuration) is not (true, var duration) ||
            Interval(entry, LockoutObservationWindow) is not (true, var window))
        {
            return null;
        }

        return new PasswordSettings(length, complexity, reversible, history, minimumAge, Never(maximumAge), threshold, Never(duration), window);
    }

    /// <summary>
    /// How long a lockout lasts under a PSO (<see cref="LockoutDuration"/>) or the domain (<c>lockoutDuration</c>), as
    /// <paramref name="attribute"/> names it. <c>Read</c> is false when it's missing or isn't an interval, which is never
    /// taken as a default. A null <c>Duration</c> is the "never" value: the account stays locked until an admin unlocks it.
    /// </summary>
    public static (bool Read, TimeSpan? Duration) LockoutDurationOf(AdminEntry entry, string attribute)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return Interval(entry, attribute) is (true, var duration) ? (true, Never(duration)) : (false, null);
    }

    /// <summary>The rules a new password must meet under a PSO; null when any of them can't be read.</summary>
    public static PasswordPolicy? PasswordRules(AdminEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (Integer(entry, MinimumLength, 0, PasswordSettings.MaxLength) is not { } length ||
            Boolean(entry, Complexity) is not { } complexity ||
            Integer(entry, HistoryLength, 0, PasswordSettings.MaxHistory) is not { } history ||
            Interval(entry, MinimumAge) is not (true, { } minimumAge) ||
            Interval(entry, MaximumAge) is not (true, var maximumAge))
        {
            return null;
        }

        return new PasswordPolicy(length, complexity, history, minimumAge, Never(maximumAge));
    }

    /// <summary>The domain's own settings, from the domain object; null when any of them can't be read.</summary>
    public static PasswordSettings? FromDomain(AdminEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (Integer(entry, "minPwdLength", 0, int.MaxValue) is not { } length ||
            Integer(entry, "pwdProperties", 0, int.MaxValue) is not { } properties ||
            Integer(entry, "pwdHistoryLength", 0, int.MaxValue) is not { } history ||
            Interval(entry, "minPwdAge") is not (true, { } minimumAge) ||
            Interval(entry, "maxPwdAge") is not (true, var maximumAge) ||
            Integer(entry, "lockoutThreshold", 0, int.MaxValue) is not { } threshold ||
            Interval(entry, "lockoutDuration") is not (true, var duration) ||
            Interval(entry, "lockOutObservationWindow") is not (true, var window))
        {
            return null;
        }

        return new PasswordSettings(
            length, (properties & DomainComplex) != 0, (properties & DomainStoreCleartext) != 0, history, minimumAge, Never(maximumAge), threshold, Never(duration), window);
    }

    /// <summary>The checklist's view of a set of settings.</summary>
    public static PasswordPolicy ToPasswordPolicy(PasswordSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        return new PasswordPolicy(settings.MinimumLength, settings.ComplexityRequired, settings.HistoryLength, settings.MinimumAge, settings.MaximumAge);
    }

    /// <summary>
    /// Each attribute's value as written to Active Directory (description is null when there's none), for a new PSO and for
    /// comparing what an admin saw with what they want.
    /// </summary>
    public static IReadOnlyDictionary<string, string?> Stored(PasswordSettingsValues values)
    {
        ArgumentNullException.ThrowIfNull(values);
        var settings = values.Settings;
        return new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase)
        {
            [Precedence] = Number(values.Precedence),
            [MinimumLength] = Number(settings.MinimumLength),
            [Complexity] = Flag(settings.ComplexityRequired),
            [ReversibleEncryption] = Flag(settings.ReversibleEncryption),
            [HistoryLength] = Number(settings.HistoryLength),
            [MinimumAge] = IntervalText(settings.MinimumAge),
            [MaximumAge] = IntervalText(settings.MaximumAge),
            [LockoutThreshold] = Number(settings.LockoutThreshold),
            [LockoutDuration] = IntervalText(settings.LockoutDuration),
            [LockoutObservationWindow] = IntervalText(settings.LockoutObservationWindow),
            [Description] = CleanDescription(values.Description),
        };
    }

    /// <summary>
    /// Whether two sets of values mean the same for one attribute. Both are read values, so a "never" Active Directory keeps
    /// as 0 and one kept as the most negative interval compare equal.
    /// </summary>
    public static bool Same(PasswordSettingsValues left, PasswordSettingsValues right, string attribute)
    {
        ArgumentNullException.ThrowIfNull(left);
        ArgumentNullException.ThrowIfNull(right);
        return string.Equals(Stored(left)[attribute], Stored(right)[attribute], StringComparison.Ordinal);
    }

    /// <summary>A description as SHIP keeps it: trimmed, and null when empty.</summary>
    public static string? CleanDescription(string? description) => string.IsNullOrWhiteSpace(description) ? null : description.Trim();

    /// <summary>Settings that make passwords easier to attack, comparing <paramref name="before"/> (null for a new policy) with <paramref name="after"/>.</summary>
    public static IReadOnlyList<string> Weakened(PasswordSettings? before, PasswordSettings after)
    {
        ArgumentNullException.ThrowIfNull(after);
        var weaker = new List<string>();
        if (after.ReversibleEncryption && before?.ReversibleEncryption != true)
        {
            weaker.Add("reversible encryption turned on");
        }

        if (before is null)
        {
            return weaker;
        }

        if (before.ComplexityRequired && !after.ComplexityRequired)
        {
            weaker.Add("complexity turned off");
        }

        if (after.MinimumLength < before.MinimumLength)
        {
            weaker.Add("shorter minimum length");
        }

        if (after.HistoryLength < before.HistoryLength)
        {
            weaker.Add("shorter password history");
        }

        if (before.LockoutThreshold > 0 && (after.LockoutThreshold == 0 || after.LockoutThreshold > before.LockoutThreshold))
        {
            weaker.Add(after.LockoutThreshold == 0 ? "lockout turned off" : "more failed sign-ins before lockout");
        }

        if (before.MaximumAge is { } maximum && (after.MaximumAge is null || after.MaximumAge > maximum))
        {
            weaker.Add(after.MaximumAge is null ? "passwords never expire" : "longer maximum age");
        }

        return weaker;
    }

    private static string Number(int value) => value.ToString(CultureInfo.InvariantCulture);

    private static string Flag(bool value) => value ? "TRUE" : "FALSE";

    /// <summary>
    /// An interval as Active Directory stores it: negative 100 ns ticks; null is "never" (the most negative value). The one
    /// span whose ticks can't be negated isn't a valid interval; it gets text no stored value has, and the rules refuse it.
    /// </summary>
    private static string IntervalText(TimeSpan? value) => value switch
    {
        null => long.MinValue.ToString(CultureInfo.InvariantCulture),
        { Ticks: long.MinValue } => "not an interval",
        { } span => (-span.Ticks).ToString(CultureInfo.InvariantCulture),
    };

    private static int? Integer(AdminEntry entry, string name, int min, int max) =>
        long.TryParse(entry.Text(name), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var value) && value >= min && value <= max ? (int)value : null;

    private static bool? Boolean(AdminEntry entry, string name) => entry.Text(name) switch
    {
        { } text when text.Equals("TRUE", StringComparison.OrdinalIgnoreCase) => true,
        { } text when text.Equals("FALSE", StringComparison.OrdinalIgnoreCase) => false,
        _ => null,
    };

    /// <summary>A stored interval: (true, null) for "never", (true, length) for a duration, (false, null) when it's missing or not a valid interval.</summary>
    private static (bool Read, TimeSpan? Value) Interval(AdminEntry entry, string name)
    {
        if (!long.TryParse(entry.Text(name), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var ticks) || ticks > 0)
        {
            return (false, null);
        }

        return ticks == long.MinValue ? (true, null) : (true, TimeSpan.FromTicks(-ticks));
    }

    // Windows treats a zero maximum age or lockout duration as "never" (expire, unlock by itself), like the most negative value.
    private static TimeSpan? Never(TimeSpan? value) => value == TimeSpan.Zero ? null : value;
}
