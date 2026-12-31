using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Ship.Channel;

namespace Ship.Portal.Components.Settings;

/// <summary>Reading, checking and describing setting values (JSON) in the portal. The broker checks everything again.</summary>
internal static partial class SettingValueText
{
    public static JsonNode? ToNode(JsonElement? element) => element is { } value ? JsonNode.Parse(value.GetRawText()) : null;

    /// <summary>A section's current values as one editable object (secrets are never part of it).</summary>
    public static JsonObject ToDraft(IEnumerable<SettingField> fields)
    {
        var draft = new JsonObject();
        foreach (var field in fields.Where(field => field.Kind != SettingKind.Secret))
        {
            draft[field.Key] = ToNode(field.Value);
        }

        return draft;
    }

    /// <summary>A new item for a list of groups, with every setting at its default.</summary>
    public static JsonObject NewItem(IEnumerable<SettingField> fields)
    {
        var item = new JsonObject();
        foreach (var field in fields.Where(field => field.Kind != SettingKind.Secret))
        {
            item[field.Key] = ToNode(field.Default);
        }

        return item;
    }

    public static string? Text(JsonNode? node) => node is JsonValue value && value.TryGetValue<string>(out var text) ? text : null;

    /// <summary>A value in a few words, for the summary of changes.</summary>
    public static string Describe(SettingField field, JsonNode? node) => node switch
    {
        null => "Not set",
        JsonArray { Count: 0 } => "None",
        JsonArray items when field.Kind == SettingKind.GroupList => items.Count == 1 ? "1 item" : $"{items.Count} items",
        JsonArray items => string.Join(", ", items.Select(item => Text(item) ?? item?.ToJsonString())),
        JsonObject => "Changed",
        JsonValue flag when field.Kind == SettingKind.Toggle => flag.GetValue<bool>() ? "On" : "Off",
        JsonValue choice when field.Kind == SettingKind.Choice =>
            field.Choices?.FirstOrDefault(option => option.Value == Text(choice))?.Label ?? Text(choice) ?? string.Empty,
        JsonValue span when field.Kind == SettingKind.Duration && TryDuration(Text(span), out var time) => Duration(time),
        _ => Text(node) is { } text ? (text.Length == 0 ? "Not set" : text) : node.ToJsonString(),
    };

    public static bool TryDuration(string? text, out TimeSpan time) =>
        TimeSpan.TryParseExact(text, "c", CultureInfo.InvariantCulture, out time) && time >= TimeSpan.Zero;

    /// <summary>"15 minutes", "1 hour 30 minutes".</summary>
    public static string Duration(TimeSpan time)
    {
        if (time == TimeSpan.Zero)
        {
            return "None";
        }

        var parts = new List<string>();
        foreach (var (count, unit) in new[] { (time.Days, "day"), (time.Hours, "hour"), (time.Minutes, "minute"), (time.Seconds, "second") })
        {
            if (count > 0)
            {
                parts.Add(count == 1 ? $"1 {unit}" : $"{count} {unit}s");
            }
        }

        return string.Join(' ', parts);
    }

    /// <summary>What the portal can tell is wrong with a value right away, or null. Mirrors the broker's own checks.</summary>
    public static string? Check(SettingField field, JsonNode? node)
    {
        var rules = field.Rules;
        var text = Text(node);
        var empty = node is null || (text is not null && text.Trim().Length == 0) || node is JsonArray { Count: 0 };
        if (empty)
        {
            return rules?.Required == true
                ? (node is JsonArray ? "Add at least one." : "This setting needs a value.")
                : !field.Optional && field.Kind is SettingKind.WholeNumber or SettingKind.Number or SettingKind.Duration or SettingKind.Choice
                    ? "This setting needs a value."
                    : null;
        }

        switch (field.Kind)
        {
            case SettingKind.WholeNumber or SettingKind.Number when node is JsonValue number && number.TryGetValue<decimal>(out var value):
                if ((rules?.Minimum is { } min && (double)value < min) || (rules?.Maximum is { } max && (double)value > max))
                {
                    return $"Enter a number from {rules!.Minimum} to {rules.Maximum}.";
                }

                break;
            case SettingKind.Duration when !TryDuration(text, out _):
                return "Enter a length of time.";
            case SettingKind.Text when text is not null:
                var trimmed = text.Trim();
                if (field.Editor == SettingEditorKind.PortalTab && !Ship.Core.Dock.DockTab.IsValid(text))
                {
                    return Ship.Core.Dock.DockTab.Problem;
                }

                if (rules?.MaxLength is { } maxLength && trimmed.Length > maxLength)
                {
                    return $"Use at most {maxLength} characters.";
                }

                if (rules?.MinLength is { } minLength && trimmed.Length < minLength)
                {
                    return $"Use at least {minLength} characters.";
                }

                if (rules?.Pattern is { } pattern && !Matches(pattern, trimmed))
                {
                    return rules.PatternMessage ?? "This isn't in the expected format.";
                }

                break;
            case SettingKind.TextList or SettingKind.GroupList when node is JsonArray items:
                if (rules?.MaxLength is { } maxItems && items.Count > maxItems)
                {
                    return $"Use at most {maxItems} items.";
                }

                break;
        }

        return null;
    }

    /// <summary>Every problem in a group of settings, by path, including the ones inside nested groups and lists.</summary>
    public static void CollectErrors(IEnumerable<SettingField> fields, JsonObject values, string prefix, Dictionary<string, string> errors)
    {
        foreach (var field in fields.Where(field => field.Kind != SettingKind.Secret))
        {
            var path = prefix.Length == 0 ? field.Key : $"{prefix}.{field.Key}";
            var node = values[field.Key];
            if (Check(field, node) is { } problem)
            {
                errors[path] = problem;
            }

            if (field.Kind == SettingKind.Group && node is JsonObject group && field.Fields is { } children)
            {
                CollectErrors(children, group, path, errors);
            }
            else if (field.Kind == SettingKind.GroupList && node is JsonArray items && field.Fields is { } itemFields)
            {
                for (var i = 0; i < items.Count; i++)
                {
                    if (items[i] is JsonObject item)
                    {
                        CollectErrors(itemFields, item, $"{path}[{i}]", errors);
                    }
                }
            }
        }
    }

    private static bool Matches(string pattern, string text)
    {
        try
        {
            return Regex.IsMatch(text, pattern, RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
        }
        catch (Exception ex) when (ex is ArgumentException or RegexMatchTimeoutException)
        {
            // The broker checks it anyway.
            return true;
        }
    }
}
