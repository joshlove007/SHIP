using System.Collections.Concurrent;
using System.ComponentModel.DataAnnotations;
using System.Globalization;
using System.Reflection;
using System.Text;
using Ship.Channel;

namespace Ship.Broker.Core.Settings;

/// <summary>
/// Turns a policy class into the settings the Settings area shows: one per public property with a setter (plus write-only
/// secrets), described by <see cref="DisplayAttribute"/>, checked with DataAnnotations and edited as
/// <see cref="SettingEditorAttribute"/> says (or as its type suggests). Any annotated class works, nested groups and
/// lists of groups included, so features never build their own settings screens.
/// </summary>
internal static class SettingsSchema
{
    private const int MaxDepth = 4;
    private const int PatternTimeoutMilliseconds = 10_000;
    private static readonly ConcurrentDictionary<Type, IReadOnlyList<SettingDescriptor>> Cache = new();
    private static readonly NullabilityInfoContext Nullability = new();
    private static readonly Lock NullabilityGate = new();

    public static IReadOnlyList<SettingDescriptor> Describe(Type type) => Describe(type, 0);

    private static IReadOnlyList<SettingDescriptor> Describe(Type type, int depth) =>
        depth > MaxDepth ? [] : Cache.GetOrAdd(type, _ => [.. Build(type, depth)]);

    private static IEnumerable<SettingDescriptor> Build(Type type, int depth)
    {
        var properties = type.GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Where(property => property.GetIndexParameters().Length == 0 && property.GetMethod is { IsPublic: true })
            .OrderBy(property => property.MetadataToken)
            .ToList();
        for (var index = 0; index < properties.Count; index++)
        {
            var property = properties[index];
            var display = property.GetCustomAttribute<DisplayAttribute>();
            var editor = property.GetCustomAttribute<SettingEditorAttribute>()?.Editor ?? SettingEditor.Default;
            var settable = property.SetMethod is { IsPublic: true };
            if (display?.GetAutoGenerateField() == false || property.IsDefined(typeof(RetiredSettingAttribute)) || (!settable && editor != SettingEditor.Secret))
            {
                continue;
            }

            yield return Describe(property, display, editor, 1000 + index, depth);
        }
    }

    private static SettingDescriptor Describe(PropertyInfo property, DisplayAttribute? display, SettingEditor editor, int fallbackOrder, int depth)
    {
        var validators = property.GetCustomAttributes<ValidationAttribute>().ToList();
        PrepareForSharing(validators);
        var type = Nullable.GetUnderlyingType(property.PropertyType) ?? property.PropertyType;
        var itemType = SettingTypes.ListItemType(property.PropertyType);
        var (kind, valueType) = editor == SettingEditor.Secret ? (SettingKind.Secret, typeof(string))
            : itemType is not null ? (SettingTypes.IsGroup(itemType) ? SettingKind.GroupList : SettingKind.TextList, itemType)
            : (KindOf(type), type);
        var optional = kind is SettingKind.Secret or SettingKind.Text or SettingKind.WholeNumber or SettingKind.Number or SettingKind.Duration or SettingKind.Choice &&
            !validators.OfType<RequiredAttribute>().Any() && IsNullable(property);
        return new SettingDescriptor
        {
            Property = property,
            Label = display?.GetName() ?? Words(property.Name),
            Description = display?.GetDescription(),
            Group = display?.GetGroupName(),
            Order = display?.GetOrder() ?? fallbackOrder,
            Kind = kind,
            Editor = Enum.Parse<SettingEditorKind>(editor.ToString()),
            ValueType = valueType,
            Optional = optional,
            Validators = validators,
            Children = kind is SettingKind.Group or SettingKind.GroupList ? Describe(valueType, depth + 1) : [],
            Choices = kind == SettingKind.Choice ? ChoicesOf(valueType) : null,
        };
    }

    /// <summary>
    /// Readies validators before the descriptor is cached and shared. Ranges with typed bounds (a duration, say) convert them on
    /// first use, and that isn't thread-safe: two checks at once could see half-converted bounds and throw. Patterns get a
    /// generous time limit: they come from SHIP's own policy classes and run in linear time, and the framework's 2 seconds
    /// can run out on a busy machine (a check that still runs out is refused, see <see cref="SettingValidation"/>).
    /// </summary>
    private static void PrepareForSharing(IEnumerable<ValidationAttribute> validators)
    {
        foreach (var validator in validators)
        {
            if (validator is RegularExpressionAttribute pattern && pattern.MatchTimeoutInMilliseconds != Timeout.Infinite)
            {
                pattern.MatchTimeoutInMilliseconds = Math.Max(pattern.MatchTimeoutInMilliseconds, PatternTimeoutMilliseconds);
            }

            if (validator is RangeAttribute or RegularExpressionAttribute)
            {
                // Both set themselves up on the first check, an empty value included.
                _ = validator.IsValid(null);
            }
        }
    }

    private static SettingKind KindOf(Type type) =>
        type == typeof(bool) ? SettingKind.Toggle
        : type == typeof(int) || type == typeof(long) || type == typeof(short) || type == typeof(byte) || type == typeof(uint) || type == typeof(ushort) ? SettingKind.WholeNumber
        : type == typeof(double) || type == typeof(float) || type == typeof(decimal) ? SettingKind.Number
        : type == typeof(TimeSpan) ? SettingKind.Duration
        : type.IsEnum ? SettingKind.Choice
        : SettingTypes.IsGroup(type) ? SettingKind.Group
        : SettingKind.Text;

    private static bool IsNullable(PropertyInfo property)
    {
        if (property.PropertyType.IsValueType)
        {
            return Nullable.GetUnderlyingType(property.PropertyType) is not null;
        }

        // NullabilityInfoContext isn't thread-safe.
        lock (NullabilityGate)
        {
            return Nullability.Create(property).ReadState != NullabilityState.NotNull;
        }
    }

    private static List<SettingChoice> ChoicesOf(Type enumType) =>
    [
        .. Enum.GetNames(enumType).Select(name =>
        {
            var display = enumType.GetField(name)?.GetCustomAttribute<DisplayAttribute>();
            return new SettingChoice(name, display?.GetName() ?? Words(name), display?.GetDescription());
        }),
    ];

    /// <summary>The checks the portal can make while the admin types, taken from the validation attributes.</summary>
    public static SettingRules? RulesOf(SettingDescriptor setting)
    {
        var rules = new SettingRules();
        foreach (var validator in setting.Validators)
        {
            rules = validator switch
            {
                RequiredAttribute => rules with { Required = true },
                RangeAttribute range when ToDouble(range.Minimum) is { } min && ToDouble(range.Maximum) is { } max => rules with { Minimum = min, Maximum = max },
                StringLengthAttribute length => rules with { MaxLength = length.MaximumLength, MinLength = length.MinimumLength > 0 ? length.MinimumLength : rules.MinLength },
                MaxLengthAttribute max when max.Length > 0 => rules with { MaxLength = max.Length },
                MinLengthAttribute min => rules with { MinLength = min.Length },
                LengthAttribute length => rules with { MinLength = length.MinimumLength, MaxLength = length.MaximumLength },
                RegularExpressionAttribute pattern => rules with { Pattern = pattern.Pattern, PatternMessage = pattern.ErrorMessage },
                _ => rules,
            };
        }

        return rules == new SettingRules() ? null : rules;
    }

    private static double? ToDouble(object? value)
    {
        try
        {
            return value is null ? null : Convert.ToDouble(value, CultureInfo.InvariantCulture);
        }
        catch (Exception ex) when (ex is FormatException or InvalidCastException or OverflowException)
        {
            return null;
        }
    }

    /// <summary>"MaxPerHour" as "Max per hour", for properties without a display name.</summary>
    internal static string Words(string name)
    {
        var builder = new StringBuilder(name.Length + 8);
        for (var i = 0; i < name.Length; i++)
        {
            var c = name[i];
            if (i > 0 && char.IsUpper(c) && (char.IsLower(name[i - 1]) || (i + 1 < name.Length && char.IsLower(name[i + 1]))))
            {
                builder.Append(' ');
                // Keep acronyms (LDAP, OU) as they are.
                var acronym = i + 1 < name.Length && char.IsUpper(name[i + 1]);
                builder.Append(acronym ? c : char.ToLowerInvariant(c));
            }
            else
            {
                builder.Append(c);
            }
        }

        return builder.ToString();
    }
}
