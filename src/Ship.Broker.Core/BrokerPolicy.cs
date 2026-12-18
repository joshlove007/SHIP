using System.Diagnostics.CodeAnalysis;
using System.Reflection;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Ship.Broker.Core;

/// <summary>
/// Reads sections of the broker policy (<c>C:\ProgramData\SHIP Broker\policy.json</c> on the DC) into policy classes.
/// Every policy class is bound the same way: settings left out keep the defaults the class sets, and a list in
/// policy.json always replaces the default list (<c>[]</c> means an empty list).
/// </summary>
/// <remarks>
/// The configuration binder alone gets lists wrong: it appends configured items to a non-empty default instead of
/// replacing it, and it skips an empty list. So the binder handles everything else, and every
/// <see cref="IReadOnlyList{T}"/> of strings that the section mentions is then read again here.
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

    // The key Unreadable() puts in place of a policy.json that couldn't be parsed. No JSON key can contain this character.
    private const string UnreadableKey = "\u0001unreadable";

    /// <summary>
    /// Stands in for a policy.json that exists but couldn't be read: every section that is asked for refuses (event 2006),
    /// so a broken file can't quietly put the defaults back. Profile's defaults are the permissive ones, so "use the
    /// defaults" would fail open.
    /// </summary>
    public static IConfiguration Unreadable(string error) =>
        new ConfigurationBuilder().AddInMemoryCollection([new KeyValuePair<string, string?>(UnreadableKey, error)]).Build();

    /// <summary>How <see cref="Parse"/> stores an empty JSON object, so <c>{}</c> stays distinct from <c>null</c>.</summary>
    public const string EmptyObject = "{}";

    // Every section some feature reads, so a misspelled section name (which would leave that feature's defaults) is refused.
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, byte> KnownSections = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Reads policy.json into configuration the way the JSON provider would (comments and trailing commas allowed, keys
    /// case-insensitive), except that an empty array keeps its own value (<see cref="EmptyList"/>) and duplicate keys are
    /// refused.
    /// </summary>
    /// <exception cref="FormatException">The text isn't a JSON object or repeats a key.</exception>
    public static IConfiguration Parse(string json)
    {
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(json, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
        }
        catch (JsonException ex)
        {
            throw new FormatException(ex.Message, ex);
        }

        using (document)
        {
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw new FormatException($"{FileName} must contain a JSON object.");
            }

            var data = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
            Flatten(document.RootElement, null, data);
            return new ConfigurationBuilder().AddInMemoryCollection(data).Build();
        }
    }

    private static void Flatten(JsonElement element, string? path, Dictionary<string, string?> data)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                var any = false;
                foreach (var property in element.EnumerateObject())
                {
                    any = true;
                    var key = path is null ? property.Name : ConfigurationPath.Combine(path, property.Name);
                    if (data.Keys.Any(existing => existing.Equals(key, StringComparison.OrdinalIgnoreCase) ||
                        existing.StartsWith(key + ConfigurationPath.KeyDelimiter, StringComparison.OrdinalIgnoreCase)))
                    {
                        throw new FormatException($"{key} appears more than once in {FileName}.");
                    }

                    Flatten(property.Value, key, data);
                }

                if (!any && path is not null)
                {
                    data[path] = EmptyObject;
                }

                break;
            case JsonValueKind.Array:
                var index = 0;
                foreach (var item in element.EnumerateArray())
                {
                    Flatten(item, ConfigurationPath.Combine(path!, index.ToString(System.Globalization.CultureInfo.InvariantCulture)), data);
                    index++;
                }

                if (index == 0)
                {
                    data[path!] = EmptyList;
                }

                break;
            case JsonValueKind.String:
                // The text "[]" would look like an empty list; a string is never a list.
                var text = element.GetString();
                data[path!] = text is EmptyList or EmptyObject
                    ? throw new FormatException($"{path} in {FileName} is the text \"{text}\". Write it without quotes.")
                    : text;
                break;
            case JsonValueKind.Null:
                data[path!] = null;
                break;
            default:
                // Numbers and true/false, as the binder expects them.
                data[path!] = element.GetRawText();
                break;
        }
    }

    /// <summary>Registers <typeparamref name="TPolicy"/> as options, bound from the <paramref name="sectionName"/> section.</summary>
    public static IServiceCollection AddBrokerPolicy<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicProperties)] TPolicy>(
        this IServiceCollection services, IConfiguration policy, string sectionName)
        where TPolicy : class
    {
        ArgumentNullException.ThrowIfNull(policy);
        KnownSections.TryAdd(sectionName, 0);
        var section = policy.GetSection(sectionName);
        services.AddOptions<TPolicy>().Configure(options =>
        {
            if (policy[UnreadableKey] is { } unreadable)
            {
                throw new InvalidOperationException($"{FileName} couldn't be read, so no part of it is used: {unreadable}");
            }

            // Every feature has registered its section by the time options are first read.
            if (policy.GetChildren().FirstOrDefault(child => !KnownSections.ContainsKey(child.Key)) is { } unknown)
            {
                throw new InvalidOperationException($"{unknown.Key} in {FileName} isn't a section the broker knows. Check the spelling against docs/broker.md.");
            }

            Bind(policy, section, options);
        });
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
        Bind(policy, policy.GetSection(sectionName), options);
        return options;
    }

    private static void Bind<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicProperties)] TPolicy>(IConfiguration policy, IConfigurationSection section, TPolicy options)
        where TPolicy : class
    {
        // A section that is there but isn't an object (null, [], a value) would otherwise leave every default in place. A null
        // section looks missing from the section itself, so look for its name among the top-level keys too.
        var present = section.Exists() || policy.GetChildren().Any(child => child.Key.Equals(section.Key, StringComparison.OrdinalIgnoreCase));
        if (present && !section.GetChildren().Any() && section.Value != EmptyObject)
        {
            throw new InvalidOperationException($"{section.Path} in {FileName} must be an object, for example {{ \"Enabled\": true }}.");
        }

        // Lists are read here (ReadList), so the binder only sees the other settings. It throws for values it can't convert
        // (for example "Enabled": "yes") and for keys the policy doesn't have: a typo such as "AllowedOu" would otherwise be
        // ignored and leave the default, which can mean "no restriction".
        var lists = section.GetChildren()
            .Select(setting => (Setting: setting, Property: typeof(TPolicy).GetProperty(setting.Key, BindingFlags.Public | BindingFlags.Instance | BindingFlags.IgnoreCase)))
            .Where(pair => pair.Property is { CanWrite: true } && pair.Property.PropertyType == typeof(IReadOnlyList<string>))
            .ToList();
        // The binder treats read-only properties (computed ones like ConsoleEnabled) as known names and silently ignores a
        // value for them, so any name that isn't a setting the policy can take is refused here first.
        foreach (var setting in section.GetChildren())
        {
            var property = typeof(TPolicy).GetProperty(setting.Key, BindingFlags.Public | BindingFlags.Instance | BindingFlags.IgnoreCase);
            if (property?.SetMethod is not { IsPublic: true })
            {
                throw new InvalidOperationException($"{setting.Path} in {FileName} isn't a setting. Check the spelling against docs/broker.md.");
            }

            // A plain setting (switch, number, text, duration, choice) must be a plain value: the binder would turn null, {}
            // or an array into the type's default, silently switching off something like NotifyOnReset.
            if (IsPlain(property.PropertyType) && (setting.Value is null or EmptyList or EmptyObject || setting.GetChildren().Any()))
            {
                throw new InvalidOperationException($"{setting.Path} in {FileName} must be a single value, not null, a list or an object.");
            }

            var type = Nullable.GetUnderlyingType(property.PropertyType) ?? property.PropertyType;

            // TimeSpan.Parse reads "15" as 15 days, "15:00" as 15 hours and "24:00:00" as 24 days, so only the invariant
            // "c" form is accepted: [d.]hh:mm:ss with hours 0 to 23 (one day is "1.00:00:00").
            if (type == typeof(TimeSpan) &&
                (setting.Value!.Count(c => c == ':') != 2 ||
                 !TimeSpan.TryParseExact(setting.Value!.Trim(), "c", System.Globalization.CultureInfo.InvariantCulture, out var duration) || duration <= TimeSpan.Zero))
            {
                throw new InvalidOperationException($"{setting.Path} in {FileName} must be a positive duration written as hours:minutes:seconds (hours 0 to 23, with days as d.hh:mm:ss), for example \"00:15:00\" or \"1.00:00:00\".");
            }

            // The binder also takes numbers and comma lists for a choice ("StartTls, None" or 2 both become None, which
            // would turn TLS off), so only one of the names is accepted.
            if (type.IsEnum && !Enum.GetNames(type).Contains(setting.Value!.Trim(), StringComparer.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException($"{setting.Path} in {FileName} must be one of: {string.Join(", ", Enum.GetNames(type))}.");
            }
        }

        var listKeys = lists.Select(pair => pair.Setting.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var others = section.AsEnumerable(makePathsRelative: true)
            .Where(pair => !listKeys.Contains(pair.Key.Split(ConfigurationPath.KeyDelimiter)[0]));
        new ConfigurationBuilder().AddInMemoryCollection(others).Build().Bind(options, binder => binder.ErrorOnUnknownConfiguration = true);
        foreach (var (setting, property) in lists)
        {
            property!.SetValue(options, ReadList(setting));
        }
    }

    private static bool IsPlain(Type type)
    {
        type = Nullable.GetUnderlyingType(type) ?? type;
        return type.IsPrimitive || type.IsEnum || type == typeof(string) || type == typeof(decimal) || type == typeof(TimeSpan) ||
            type == typeof(DateTimeOffset) || type == typeof(Guid) || type == typeof(Uri);
    }

    // Only a real JSON array of text is a list: [] (stored as EmptyList by Parse) is empty, and anything else (a string,
    // "", null, {}, or a null or object inside the array) is refused rather than guessed at, because an empty list in a
    // setting like AllowedOus means "no restriction".
    private static string[] ReadList(IConfigurationSection setting)
    {
        var items = setting.GetChildren().ToList();
        if (setting.Value == EmptyList && items.Count == 0)
        {
            return [];
        }

        return setting.Value is null && items.Count > 0 && items.All(item => item.Value is not null and not EmptyList and not EmptyObject && !item.GetChildren().Any())
            ? [.. items.Select(item => item.Value!)]
            : throw new InvalidOperationException($"{setting.Path} in {FileName} must be a list of text, for example [ \"first\", \"second\" ].");
    }
}
