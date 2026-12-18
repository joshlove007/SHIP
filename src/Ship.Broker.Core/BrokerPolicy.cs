using System.Collections;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Reflection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core;

/// <summary>
/// Reads sections of the broker policy (<c>C:\ProgramData\SHIP Broker\policy.json</c> on the DC) into policy classes.
/// Every policy class is bound the same way: settings left out keep the defaults the class sets, and a list in
/// policy.json always replaces the default list (<c>[]</c> means an empty list).
/// </summary>
/// <remarks>
/// Reading is strict, because a value that is quietly ignored or guessed at can leave a default that means "no
/// restriction": unknown section and setting names, a section or group that isn't an object, a plain setting given null,
/// a list or an object, anything but a real JSON array for a list, choices other than one of their names, and durations
/// not written as hours:minutes:seconds are all refused, naming the setting. The configuration binder handles the plain
/// settings; lists (of text or of groups of settings) and nested groups are read here at every depth, since the binder
/// appends configured items to a non-empty default list instead of replacing it and skips an empty list.
/// </remarks>
public static class BrokerPolicy
{
    public const string FileName = "policy.json";

    /// <summary>
    /// How <see cref="Parse"/> stores an empty JSON array. The standard JSON configuration provider stores <c>[]</c>,
    /// <c>""</c> and nothing at all the same way, which would let a malformed setting read as an empty list; for a list like
    /// AllowedOus an empty list means "no restriction", so the difference has to survive.
    /// </summary>
    public const string EmptyList = "[]";

    /// <summary>How <see cref="Parse"/> stores an empty JSON object, so <c>{}</c> stays distinct from <c>null</c>.</summary>
    public const string EmptyObject = "{}";

    // The key Unreadable() puts in place of a policy.json that couldn't be parsed. No JSON key can contain this character.
    internal const string UnreadableKey = "\u0001unreadable";

    /// <summary>
    /// Stands in for a policy.json that exists but couldn't be read: every section that is asked for refuses (event 2006),
    /// so a broken file can't quietly put the defaults back. Profile's defaults are the permissive ones, so "use the
    /// defaults" would fail open.
    /// </summary>
    public static IConfiguration Unreadable(string error) =>
        new ConfigurationBuilder().AddInMemoryCollection([new KeyValuePair<string, string?>(UnreadableKey, error)]).Build();

    /// <summary>
    /// Reads policy.json into configuration the way the JSON provider would (comments and trailing commas allowed, keys
    /// case-insensitive), except that an empty array or object keeps its own value (<see cref="EmptyList"/>,
    /// <see cref="EmptyObject"/>), and duplicate keys and the text <c>"[]"</c> or <c>"{}"</c> are refused.
    /// </summary>
    /// <exception cref="FormatException">The text isn't a JSON object, repeats a key or quotes an empty list or object.</exception>
    public static IConfiguration Parse(string json)
    {
        if (!PolicyJson.TryParse(json, out var document, out var problem) || !PolicyJson.Flatten(document, out var data, out problem))
        {
            throw new FormatException(problem);
        }

        return new ConfigurationBuilder().AddInMemoryCollection(data).Build();
    }

    /// <summary>
    /// Registers <typeparamref name="TPolicy"/> as options, bound from the <paramref name="sectionName"/> section. Read it
    /// through <see cref="IOptionsMonitor{TOptions}.CurrentValue"/>: when the policy changes (saved in Settings, or
    /// policy.json edited by hand) the next read has the new values. A class marked
    /// <see cref="SettingsSectionAttribute"/> also becomes a page in the Settings area. Every registered section is a
    /// known one: any other section name in policy.json makes every feature refuse, since it's most likely a misspelling
    /// that would leave that feature's defaults. A section that breaks its own rules (the ones Settings checks: ranges,
    /// distinguished names, rules between settings) is refused too; reloads and saves never apply such values, but the file
    /// the service starts with could have them.
    /// </summary>
    public static IServiceCollection AddBrokerPolicy<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicProperties)] TPolicy>(
        this IServiceCollection services, IConfiguration policy, string sectionName)
        where TPolicy : class
    {
        ArgumentNullException.ThrowIfNull(policy);
        var settings = new Lazy<IReadOnlyList<SettingDescriptor>>(() => SettingsSchema.Describe(typeof(TPolicy)));
        services.AddOptions<TPolicy>().Configure<IEnumerable<BrokerPolicySection>>((options, sections) =>
        {
            if (Unusable(policy, sections.Select(section => section.SectionName)) is { } problem)
            {
                throw new InvalidOperationException(problem);
            }

            Bind(policy, sectionName, options);
            if (SettingValidation.Problem(sectionName, settings.Value, options) is { } broken)
            {
                throw new InvalidOperationException($"{FileName} has settings that break their rules, so they aren't used: {broken}");
            }
        });
        services.AddSingleton<IOptionsChangeTokenSource<TPolicy>>(new ConfigurationChangeTokenSource<TPolicy>(Options.DefaultName, policy));
        services.AddSingleton(new BrokerPolicySection(typeof(TPolicy), sectionName));
        return services;
    }

    /// <summary>Reads one section into a new <typeparamref name="TPolicy"/>, for code that runs outside the service.</summary>
    public static TPolicy Read<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicProperties)] TPolicy>(IConfiguration policy, string sectionName)
        where TPolicy : class, new()
    {
        ArgumentNullException.ThrowIfNull(policy);
        if (policy[UnreadableKey] is { } unreadable)
        {
            throw new InvalidOperationException($"{FileName} couldn't be read: {unreadable}");
        }

        var options = new TPolicy();
        Bind(policy, sectionName, options);
        return options;
    }

    /// <summary>
    /// Why no section of <paramref name="policy"/> can be used: the file couldn't be read, or it has a section no feature
    /// knows (<paramref name="knownSections"/>). Null when neither.
    /// </summary>
    internal static string? Unusable(IConfiguration policy, IEnumerable<string> knownSections)
    {
        if (policy[UnreadableKey] is { } unreadable)
        {
            return $"{FileName} couldn't be read, so no part of it is used: {unreadable}";
        }

        var known = knownSections.ToHashSet(StringComparer.OrdinalIgnoreCase);
        return policy.GetChildren().FirstOrDefault(child => !known.Contains(child.Key)) is { } unknown
            ? $"{unknown.Key} in {FileName} isn't a section the broker knows. Check the spelling against docs/broker.md."
            : null;
    }

    /// <summary>
    /// Binds the <paramref name="sectionName"/> section of <paramref name="policy"/> onto <paramref name="options"/>. Throws,
    /// naming the setting, for anything it can't use.
    /// </summary>
    internal static void Bind(IConfiguration policy, string sectionName, object options)
    {
        var section = policy.GetSection(sectionName);

        // A section that is there but isn't an object (null, [], a value) would otherwise leave every default in place. A null
        // section looks missing from the section itself, so look for its name among the top-level keys too.
        if (section.Exists() || policy.GetChildren().Any(child => child.Key.Equals(sectionName, StringComparison.OrdinalIgnoreCase)))
        {
            RequireObject(section, "{ \"Enabled\": true }");
        }

        BindObject(section, options);
    }

    private static void RequireObject(IConfigurationSection section, string example)
    {
        if (!section.GetChildren().Any() && section.Value != EmptyObject)
        {
            throw new InvalidOperationException($"{section.Path} in {FileName} must be an object, for example {example}.");
        }
    }

    private static void BindObject(IConfigurationSection section, object target)
    {
        var type = target.GetType();
        var deferred = new List<(IConfigurationSection Setting, PropertyInfo Property)>();
        foreach (var setting in section.GetChildren())
        {
            // The binder treats read-only properties (computed ones like ConsoleEnabled) as known names and silently ignores
            // a value for them, so any name that isn't a setting the policy can take is refused here first. A typo such as
            // "AllowedOu" would otherwise be ignored and leave the default, which can mean "no restriction".
            var property = type.GetProperty(setting.Key, BindingFlags.Public | BindingFlags.Instance | BindingFlags.IgnoreCase);
            if (property?.SetMethod is not { IsPublic: true } || property.GetIndexParameters().Length > 0)
            {
                throw new InvalidOperationException($"{setting.Path} in {FileName} isn't a setting. Check the spelling against docs/broker.md.");
            }

            if (SettingTypes.ListItemType(property.PropertyType) is not null || SettingTypes.IsGroup(property.PropertyType))
            {
                deferred.Add((setting, property));
            }
            else if (IsPlain(property.PropertyType))
            {
                CheckPlain(setting, property.PropertyType);
            }
        }

        // The binder sees only the plain settings, under their full paths so its errors name the setting. It throws for values
        // it can't convert (for example "Enabled": "yes").
        var handled = deferred.Select(pair => pair.Setting.Path).ToList();
        var plain = section.AsEnumerable()
            .Where(pair => pair.Key.Length > section.Path.Length &&
                !handled.Any(path => pair.Key.Equals(path, StringComparison.OrdinalIgnoreCase) ||
                    pair.Key.StartsWith(path + ConfigurationPath.KeyDelimiter, StringComparison.OrdinalIgnoreCase)));
        new ConfigurationBuilder().AddInMemoryCollection(plain).Build().GetSection(section.Path)
            .Bind(target, binder => binder.ErrorOnUnknownConfiguration = true);

        foreach (var (setting, property) in deferred)
        {
            if (SettingTypes.ListItemType(property.PropertyType) is { } itemType)
            {
                property.SetValue(target, ReadList(setting, property.PropertyType, itemType));
            }
            else
            {
                RequireObject(setting, "{ ... }");
                var nested = property.GetValue(target) ?? Activator.CreateInstance(property.PropertyType)!;
                BindObject(setting, nested);
                property.SetValue(target, nested);
            }
        }
    }

    private static bool IsPlain(Type type)
    {
        type = Nullable.GetUnderlyingType(type) ?? type;
        return type.IsPrimitive || type.IsEnum || type == typeof(string) || type == typeof(decimal) || type == typeof(TimeSpan) ||
            type == typeof(DateTimeOffset) || type == typeof(Guid) || type == typeof(Uri);
    }

    private static void CheckPlain(IConfigurationSection setting, Type propertyType)
    {
        // A plain setting (switch, number, text, duration, choice) must be a plain value: the binder would turn null, {} or
        // an array into the type's default, silently switching off something like NotifyOnReset.
        if (setting.Value is null or EmptyList or EmptyObject || setting.GetChildren().Any())
        {
            throw new InvalidOperationException($"{setting.Path} in {FileName} must be a single value, not null, a list or an object.");
        }

        var type = Nullable.GetUnderlyingType(propertyType) ?? propertyType;

        // TimeSpan.Parse reads "15" as 15 days, "15:00" as 15 hours and "24:00:00" as 24 days, so only the invariant "c"
        // form is accepted: [d.]hh:mm:ss with hours 0 to 23 (one day is "1.00:00:00").
        if (type == typeof(TimeSpan) && !IsDuration(setting.Value))
        {
            throw new InvalidOperationException($"{setting.Path} in {FileName} must be a positive duration written as hours:minutes:seconds (hours 0 to 23, with days as d.hh:mm:ss), for example \"00:15:00\" or \"1.00:00:00\".");
        }

        // The binder also takes numbers and comma lists for a choice ("StartTls, None" or 2 both become None, which would
        // turn TLS off), so only one of the names is accepted.
        if (type.IsEnum && !Enum.GetNames(type).Contains(setting.Value.Trim(), StringComparer.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"{setting.Path} in {FileName} must be one of: {string.Join(", ", Enum.GetNames(type))}.");
        }
    }

    /// <summary>Whether <paramref name="text"/> is a positive duration in the invariant "c" form, [d.]hh:mm:ss with hours 0 to 23.</summary>
    internal static bool IsDuration(string? text) =>
        text is not null && text.Count(c => c == ':') == 2 &&
        TimeSpan.TryParseExact(text.Trim(), "c", CultureInfo.InvariantCulture, out var duration) && duration > TimeSpan.Zero;

    // Only a real JSON array is a list: [] (stored as EmptyList) is empty, and anything else (a string, "", null, {}) is
    // refused rather than guessed at, because an empty list in a setting like AllowedOus means "no restriction". An item of
    // the wrong shape (a null, [] or {} among text, an object among text, text or {} among groups of settings) is refused
    // rather than dropped, for the same reason.
    private static object ReadList(IConfigurationSection setting, Type listType, Type itemType)
    {
        var isGroup = SettingTypes.IsGroup(itemType);
        var children = setting.GetChildren().ToList();
        if (setting.Value == EmptyList && children.Count == 0)
        {
            return SettingTypes.CreateList(listType, itemType, new ArrayList());
        }

        // Blank text is refused too: it would read as "matches nothing", and Settings refuses it, so a save can't quietly drop it.
        if (setting.Value is not null || children.Count == 0 || !children.All(child => isGroup
            ? child.Value is null && child.GetChildren().Any()
            : child.Value is not null and not EmptyList and not EmptyObject && !child.GetChildren().Any() &&
              (itemType != typeof(string) || !string.IsNullOrWhiteSpace(child.Value))))
        {
            throw new InvalidOperationException(itemType == typeof(string)
                ? $"{setting.Path} in {FileName} must be a list of text without empty entries, for example [ \"first\", \"second\" ]."
                : isGroup
                    ? $"{setting.Path} in {FileName} must be a list of groups of settings, for example [ {{ ... }}, {{ ... }} ]."
                    : $"{setting.Path} in {FileName} must be a list of values, for example [ 1, 2 ].");
        }

        var items = new ArrayList();
        foreach (var child in children)
        {
            if (itemType == typeof(string))
            {
                items.Add(child.Value!);
            }
            else if (isGroup)
            {
                var item = Activator.CreateInstance(itemType)!;
                BindObject(child, item);
                items.Add(item);
            }
            else
            {
                if (IsPlain(itemType))
                {
                    CheckPlain(child, itemType);
                }

                items.Add(child.Get(itemType)!);
            }
        }

        return SettingTypes.CreateList(listType, itemType, items);
    }
}
