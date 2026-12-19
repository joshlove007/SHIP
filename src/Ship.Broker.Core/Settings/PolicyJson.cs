using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;

namespace Ship.Broker.Core.Settings;

/// <summary>Reading, writing and flattening policy.json the way the configuration system reads JSON files.</summary>
internal static class PolicyJson
{
    private static readonly JsonDocumentOptions ReadOptions = new() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };

    // policy.json is edited by hand too, so keep DNs and quotes readable (no \u003D for '=').
    private static readonly JsonSerializerOptions WriteOptions = new() { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>Parses the file. No file (or an empty one) is an empty policy; anything but a JSON object is a problem.</summary>
    public static bool TryParse(string? text, out JsonObject document, out string? problem)
    {
        document = [];
        problem = null;
        if (string.IsNullOrWhiteSpace(text))
        {
            return true;
        }

        try
        {
            if (JsonNode.Parse(text, documentOptions: ReadOptions) is JsonObject parsed)
            {
                document = parsed;
                return Flatten(parsed, out _, out problem);
            }

            problem = $"{BrokerPolicy.FileName} must hold one JSON object, starting with {{ and ending with }}.";
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException or InvalidOperationException)
        {
            // ArgumentException: the same name twice in one object.
            problem = $"{BrokerPolicy.FileName} isn't valid JSON: {ex.Message}";
        }

        return false;
    }

    public static string Serialize(JsonObject document) => document.ToJsonString(WriteOptions) + Environment.NewLine;

    /// <summary>
    /// The document as configuration keys (<c>Recovery:AllowedOus:0</c>), like the JSON configuration provider, except that
    /// [] and {} keep values of their own (<see cref="BrokerPolicy.EmptyList"/>, <see cref="BrokerPolicy.EmptyObject"/>) so
    /// neither reads like null or "", the text "[]" or "{}" is refused, and so is a name given twice (names don't depend on
    /// upper or lower case). true and false become "True" and "False", and null is a key with no value.
    /// </summary>
    public static bool Flatten(JsonObject document, out Dictionary<string, string?> data, out string? problem)
    {
        data = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        problem = null;
        try
        {
            Visit(document, null, data);
            return true;
        }
        catch (FormatException ex)
        {
            problem = ex.Message;
            return false;
        }
    }

    private static void Visit(JsonNode? node, string? path, Dictionary<string, string?> data)
    {
        switch (node)
        {
            case JsonObject obj:
                if (obj.Count == 0 && path is not null)
                {
                    Add(data, path, BrokerPolicy.EmptyObject);
                }

                foreach (var (key, child) in obj)
                {
                    var childPath = path is null ? key : ConfigurationPath.Combine(path, key);
                    if (data.Keys.Any(existing => existing.Equals(childPath, StringComparison.OrdinalIgnoreCase) ||
                        existing.StartsWith(childPath + ConfigurationPath.KeyDelimiter, StringComparison.OrdinalIgnoreCase)))
                    {
                        throw new FormatException($"{childPath} appears more than once in {BrokerPolicy.FileName} (names don't depend on upper or lower case).");
                    }

                    Visit(child, childPath, data);
                }

                break;
            case JsonArray array:
                // [] is the only way to write an empty list; null, {}, "" and a missing setting are all something else.
                if (array.Count == 0 && path is not null)
                {
                    Add(data, path, BrokerPolicy.EmptyList);
                }

                for (var i = 0; i < array.Count; i++)
                {
                    Visit(array[i], ConfigurationPath.Combine(path ?? string.Empty, i.ToString(CultureInfo.InvariantCulture)), data);
                }

                break;
            case JsonValue value when path is not null:
                Add(data, path, value.GetValueKind() switch
                {
                    // The text "[]" would look like an empty list; a string is never a list.
                    JsonValueKind.String when value.GetValue<string>() is BrokerPolicy.EmptyList or BrokerPolicy.EmptyObject =>
                        throw new FormatException($"{path} in {BrokerPolicy.FileName} is the text \"{value.GetValue<string>()}\". Write it without quotes."),
                    JsonValueKind.String => value.GetValue<string>(),
                    JsonValueKind.True => bool.TrueString,
                    JsonValueKind.False => bool.FalseString,
                    _ => value.ToJsonString(),
                });
                break;
            case null when path is not null:
                Add(data, path, null);
                break;
        }
    }

    private static void Add(Dictionary<string, string?> data, string path, string? value)
    {
        if (!data.TryAdd(path, value))
        {
            throw new FormatException($"{path} appears more than once in {BrokerPolicy.FileName} (names don't depend on upper or lower case).");
        }
    }

    /// <summary>
    /// Configuration (for example a test's dictionary) as a document. Values stay text, except the markers
    /// <see cref="BrokerPolicy.EmptyList"/> and <see cref="BrokerPolicy.EmptyObject"/>; numbered children become lists, and a
    /// setting with no value (null in a dictionary) is left out, so it keeps its default.
    /// </summary>
    public static JsonObject FromConfiguration(IConfiguration configuration)
    {
        var document = new JsonObject();
        foreach (var child in configuration.GetChildren().Where(IsSet))
        {
            document[child.Key] = FromSection(child);
        }

        return document;
    }

    private static JsonNode? FromSection(IConfigurationSection section)
    {
        var children = section.GetChildren().ToList();
        if (children.Count == 0)
        {
            return section.Value switch
            {
                BrokerPolicy.EmptyList => new JsonArray(),
                BrokerPolicy.EmptyObject => new JsonObject(),
                { } value => JsonValue.Create(value),
                null => null,
            };
        }

        if (children.Select((child, index) => child.Key == index.ToString(CultureInfo.InvariantCulture)).All(matches => matches))
        {
            return new JsonArray([.. children.Select(FromSection)]);
        }

        var obj = new JsonObject();
        foreach (var child in children.Where(IsSet))
        {
            obj[child.Key] = FromSection(child);
        }

        return obj;
    }

    private static bool IsSet(IConfigurationSection section) => section.Value is not null || section.GetChildren().Any();

    /// <summary>The name a section has in the document (configuration names ignore case), or null when it isn't there.</summary>
    public static string? FindKey(JsonObject obj, string name) =>
        obj.Select(entry => entry.Key).FirstOrDefault(key => string.Equals(key, name, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// A section as one object however policy.json writes it: nested (<c>{ "Admin": { "Group": "x" } }</c>), as flattened
    /// names (<c>{ "Admin:Group": "x" }</c>) or both, which the configuration system reads the same. Null when the document
    /// doesn't have it. <paramref name="keys"/> are the document's names that hold it, so a save can replace them all.
    /// </summary>
    /// <remarks>
    /// Flattened names that can't be folded into one object (<c>"Admin:X": 1</c> next to <c>"Admin:X:Y": 2</c>, or a nested
    /// section that isn't an object) leave the section as just its nested part, as before flattened names were looked at;
    /// <see cref="SectionKeys"/> still finds them all.
    /// </remarks>
    public static JsonNode? FindSection(JsonObject document, string name, out IReadOnlyList<string> keys)
    {
        var nested = FindKey(document, name);
        var prefix = name + ConfigurationPath.KeyDelimiter;
        var flattened = SectionKeys(document, name).Where(key => key != nested).ToList();
        keys = nested is null ? [] : [nested];
        if (flattened.Count == 0 || (nested is not null && document[nested] is not JsonObject))
        {
            return nested is null ? null : document[nested];
        }

        var section = nested is null ? [] : (JsonObject)document[nested]!.DeepClone();
        foreach (var key in flattened)
        {
            var path = key[prefix.Length..].Split(ConfigurationPath.KeyDelimiter);
            var node = document[key]?.DeepClone();
            for (var i = path.Length - 1; i > 0; i--)
            {
                node = new JsonObject { [path[i]] = node };
            }

            if (path.Any(segment => segment.Length == 0) || !Fold(section, path[0], node))
            {
                return nested is null ? null : document[nested];
            }
        }

        keys = nested is null ? flattened : [nested, .. flattened];
        return AsLists(section);
    }

    /// <summary>Every name in the document that holds part of a section: its own and its flattened ones (<c>Admin:Group</c>).</summary>
    public static List<string> SectionKeys(JsonObject document, string name) =>
        [.. document.Select(entry => entry.Key).Where(key =>
            string.Equals(key, name, StringComparison.OrdinalIgnoreCase) ||
            key.StartsWith(name + ConfigurationPath.KeyDelimiter, StringComparison.OrdinalIgnoreCase))];

    // Puts value at name in target, merging objects (a list merges by its item numbers, as configuration reads
    // "AllowedOus:1" next to "AllowedOus": [...]), and refuses (false) where two values would land on one name.
    private static bool Fold(JsonObject target, string name, JsonNode? value)
    {
        if (FindKey(target, name) is not { } existing)
        {
            target[name] = value?.DeepClone();
            return true;
        }

        if (target[existing] is JsonArray list)
        {
            target[existing] = Numbered(list);
        }

        var from = value is JsonArray items ? Numbered(items) : value as JsonObject;
        return target[existing] is JsonObject into && from is not null && from.All(entry => Fold(into, entry.Key, entry.Value));
    }

    private static JsonObject Numbered(JsonArray list) =>
        new(list.Select((item, index) => KeyValuePair.Create(index.ToString(CultureInfo.InvariantCulture), item?.DeepClone())));

    // Objects named 0, 1, 2... (every number once, in any order) are lists, as configuration reads them, so they're arrays again.
    private static JsonNode? AsLists(JsonNode? node) => node switch
    {
        JsonObject obj when ListItems(obj) is { } items => new JsonArray([.. items.Select(AsLists)]),
        JsonObject obj => new JsonObject(obj.Select(entry => KeyValuePair.Create(entry.Key, AsLists(entry.Value)))),
        JsonArray array => new JsonArray([.. array.Select(AsLists)]),
        _ => node?.DeepClone(),
    };

    private static JsonNode?[]? ListItems(JsonObject obj)
    {
        if (obj.Count == 0)
        {
            return null;
        }

        var items = new JsonNode?[obj.Count];
        var seen = new bool[obj.Count];
        foreach (var (name, value) in obj)
        {
            if (!int.TryParse(name, NumberStyles.None, CultureInfo.InvariantCulture, out var index) || index >= obj.Count ||
                index.ToString(CultureInfo.InvariantCulture) != name || seen[index])
            {
                return null;
            }

            seen[index] = true;
            items[index] = value;
        }

        return items;
    }

    /// <summary>A short fingerprint of a section's content, so a change made meanwhile can be noticed.</summary>
    public static string Version(JsonNode? section)
    {
        var text = section?.ToJsonString() ?? "null";
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)))[..16];
    }
}
