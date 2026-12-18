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
    /// The document as configuration keys (<c>Recovery:AllowedOus:0</c>), like the JSON configuration provider: [] is a key with
    /// an empty value, {} a key with no value, true and false become "True" and "False", and null means "not set".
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
                    Add(data, path, null);
                }

                foreach (var (key, child) in obj)
                {
                    Visit(child, path is null ? key : ConfigurationPath.Combine(path, key), data);
                }

                break;
            case JsonArray array:
                // [] is an empty value, which policy lists read as "none"; null and {} have no value and are refused there.
                if (array.Count == 0 && path is not null)
                {
                    Add(data, path, string.Empty);
                }

                for (var i = 0; i < array.Count; i++)
                {
                    Visit(array[i], ConfigurationPath.Combine(path ?? string.Empty, i.ToString(CultureInfo.InvariantCulture)), data);
                }

                break;
            case JsonValue value when path is not null:
                Add(data, path, value.GetValueKind() switch
                {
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

    /// <summary>Configuration (for example a test's dictionary) as a document. Values stay text; numbered children become lists.</summary>
    public static JsonObject FromConfiguration(IConfiguration configuration)
    {
        var document = new JsonObject();
        foreach (var child in configuration.GetChildren())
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
            return section.Value is { } value ? JsonValue.Create(value) : null;
        }

        if (children.Select((child, index) => child.Key == index.ToString(CultureInfo.InvariantCulture)).All(matches => matches))
        {
            return new JsonArray([.. children.Select(FromSection)]);
        }

        var obj = new JsonObject();
        foreach (var child in children)
        {
            obj[child.Key] = FromSection(child);
        }

        return obj;
    }

    /// <summary>The name a section has in the document (configuration names ignore case), or null when it isn't there.</summary>
    public static string? FindKey(JsonObject obj, string name) =>
        obj.Select(entry => entry.Key).FirstOrDefault(key => string.Equals(key, name, StringComparison.OrdinalIgnoreCase));

    /// <summary>A short fingerprint of a section's content, so a change made meanwhile can be noticed.</summary>
    public static string Version(JsonNode? section)
    {
        var text = section?.ToJsonString() ?? "null";
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)))[..16];
    }
}
