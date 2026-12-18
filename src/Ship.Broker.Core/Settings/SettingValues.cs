using System.Collections;
using System.ComponentModel;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Ship.Channel;

namespace Ship.Broker.Core.Settings;

/// <summary>
/// Settings values as JSON: what the portal shows and sends, and what's written to policy.json. Reading a change checks
/// each value's type and reports the setting that's wrong instead of guessing.
/// </summary>
internal static class SettingValues
{
    public const int MaxTextLength = 4000;
    public const int MaxItems = 200;

    /// <summary>A value as JSON, the same shape the portal edits and policy.json stores. Null means "no value".</summary>
    public static JsonNode? ToJson(SettingDescriptor setting, object? value) => setting.Kind switch
    {
        SettingKind.Secret => null,
        SettingKind.TextList => value is IEnumerable items ? new JsonArray([.. items.Cast<object?>().Select(item => ScalarToJson(setting.ValueType, item))]) : null,
        SettingKind.GroupList => value is IEnumerable items ? new JsonArray([.. items.Cast<object?>().Select(item => GroupToJson(setting.Children, item))]) : null,
        SettingKind.Group => GroupToJson(setting.Children, value),
        _ => ScalarToJson(setting.ValueType, value),
    };

    /// <summary>Every stored setting of a group, as a JSON object.</summary>
    public static JsonObject? GroupToJson(IReadOnlyList<SettingDescriptor> settings, object? group)
    {
        if (group is null)
        {
            return null;
        }

        var result = new JsonObject();
        foreach (var setting in settings.Where(setting => setting.IsStored))
        {
            result[setting.Key] = ToJson(setting, setting.Property.GetValue(group));
        }

        return result;
    }

    private static JsonValue? ScalarToJson(Type type, object? value) => value switch
    {
        null => null,
        bool flag => JsonValue.Create(flag),
        string text => JsonValue.Create(text),
        TimeSpan span => JsonValue.Create(span.ToString("c", CultureInfo.InvariantCulture)),
        Enum choice => JsonValue.Create(choice.ToString()),
        int or long or short or byte or uint or ushort => JsonValue.Create(Convert.ToInt64(value, CultureInfo.InvariantCulture)),
        double or float or decimal => JsonValue.Create(Convert.ToDecimal(value, CultureInfo.InvariantCulture)),
        _ => JsonValue.Create(TypeDescriptor.GetConverter(type).ConvertToInvariantString(value)),
    };

    /// <summary>
    /// Applies the values in <paramref name="values"/> (a JSON object of setting keys) to <paramref name="target"/>. Settings
    /// left out keep their value; anything that can't be used is reported in <paramref name="errors"/>, by path.
    /// </summary>
    public static void Apply(IReadOnlyList<SettingDescriptor> settings, object target, JsonElement values, string prefix, List<SettingFieldError> errors)
    {
        if (values.ValueKind != JsonValueKind.Object)
        {
            errors.Add(new SettingFieldError(prefix, "Expected a group of settings."));
            return;
        }

        foreach (var property in values.EnumerateObject())
        {
            var path = Path(prefix, property.Name);
            var setting = settings.FirstOrDefault(candidate => string.Equals(candidate.Key, property.Name, StringComparison.OrdinalIgnoreCase));
            if (setting is null)
            {
                errors.Add(new SettingFieldError(path, "This broker doesn't have this setting. Reload the page."));
            }
            else if (!setting.IsStored)
            {
                errors.Add(new SettingFieldError(path, "This setting can't be changed this way."));
            }
            else if (TryRead(setting, property.Value, setting.Property.GetValue(target), path, errors, out var value))
            {
                setting.Property.SetValue(target, value);
            }
        }
    }

    private static bool TryRead(SettingDescriptor setting, JsonElement json, object? current, string path, List<SettingFieldError> errors, out object? value)
    {
        value = null;
        if (json.ValueKind == JsonValueKind.Null)
        {
            if (setting.Optional)
            {
                return true;
            }

            errors.Add(new SettingFieldError(path, "This setting needs a value."));
            return false;
        }

        switch (setting.Kind)
        {
            case SettingKind.TextList:
            case SettingKind.GroupList:
                if (json.ValueKind != JsonValueKind.Array || json.GetArrayLength() > MaxItems)
                {
                    errors.Add(new SettingFieldError(path, json.ValueKind == JsonValueKind.Array ? $"Use at most {MaxItems} items." : "Expected a list."));
                    return false;
                }

                var items = new ArrayList();
                var failed = false;
                var index = 0;
                foreach (var item in json.EnumerateArray())
                {
                    var itemPath = $"{path}[{index++}]";
                    if (setting.Kind == SettingKind.GroupList)
                    {
                        var group = Activator.CreateInstance(setting.ValueType)!;
                        var before = errors.Count;
                        Apply(setting.Children, group, item, itemPath, errors);
                        failed |= errors.Count > before;
                        items.Add(group);
                    }
                    else if (TryReadScalar(setting, setting.ValueType, item, itemPath, errors, out var scalar))
                    {
                        // A blank entry is refused, never dropped: in a list like AllowedOus [" "] matches no one, while
                        // dropping it would leave [], which means everyone.
                        if (scalar is null)
                        {
                            errors.Add(new SettingFieldError(itemPath, "This entry is empty. Fill it in or remove it."));
                            failed = true;
                        }
                        else
                        {
                            items.Add(scalar);
                        }
                    }
                    else
                    {
                        failed = true;
                    }
                }

                value = SettingTypes.CreateList(setting.Property.PropertyType, setting.ValueType, items);
                return !failed;

            case SettingKind.Group:
                var target = current ?? Activator.CreateInstance(setting.ValueType)!;
                var count = errors.Count;
                Apply(setting.Children, target, json, path, errors);
                value = target;
                return errors.Count == count;

            default:
                if (!TryReadScalar(setting, setting.ValueType, json, path, errors, out value))
                {
                    return false;
                }

                if (value is null && !setting.Optional)
                {
                    // Cleared text that has to exist is stored as empty text.
                    value = setting.Kind == SettingKind.Text ? string.Empty : null;
                    if (value is null)
                    {
                        errors.Add(new SettingFieldError(path, "This setting needs a value."));
                        return false;
                    }
                }

                return true;
        }
    }

    private static bool TryReadScalar(SettingDescriptor setting, Type type, JsonElement json, string path, List<SettingFieldError> errors, out object? value)
    {
        value = null;
        string? message = null;
        switch (setting.Kind)
        {
            case SettingKind.Toggle:
                if (json.ValueKind is JsonValueKind.True or JsonValueKind.False)
                {
                    value = json.GetBoolean();
                }
                else
                {
                    message = "Choose on or off.";
                }

                break;

            case SettingKind.WholeNumber:
                if (json.ValueKind == JsonValueKind.Number && json.TryGetInt64(out var whole))
                {
                    try
                    {
                        value = Convert.ChangeType(whole, type, CultureInfo.InvariantCulture);
                    }
                    catch (OverflowException)
                    {
                        message = "That number is too large.";
                    }
                }
                else
                {
                    message = "Enter a whole number.";
                }

                break;

            case SettingKind.Number:
                if (json.ValueKind == JsonValueKind.Number && json.TryGetDecimal(out var number))
                {
                    value = Convert.ChangeType(number, type, CultureInfo.InvariantCulture);
                }
                else
                {
                    message = "Enter a number.";
                }

                break;

            case SettingKind.Duration:
                if (json.ValueKind == JsonValueKind.String && BrokerPolicy.IsDuration(json.GetString()) &&
                    TimeSpan.TryParseExact(json.GetString(), "c", CultureInfo.InvariantCulture, out var span))
                {
                    value = span;
                }
                else
                {
                    message = "Enter a length of time longer than zero as hours:minutes:seconds, for example 00:15:00 for 15 minutes.";
                }

                break;

            case SettingKind.Choice:
                if (json.ValueKind == JsonValueKind.String && Enum.GetNames(type).FirstOrDefault(name => string.Equals(name, json.GetString(), StringComparison.OrdinalIgnoreCase)) is { } name)
                {
                    value = Enum.Parse(type, name);
                }
                else
                {
                    message = "Choose one of the options.";
                }

                break;

            default:
                if (json.ValueKind != JsonValueKind.String)
                {
                    message = "Enter text.";
                    break;
                }

                var text = json.GetString()!.Trim();
                if (text.Length > MaxTextLength)
                {
                    message = $"Use at most {MaxTextLength} characters.";
                }
                else if (text.Any(c => char.IsControl(c) && !(setting.Editor == SettingEditorKind.MultilineText && c is '\n' or '\r' or '\t')))
                {
                    message = setting.Editor == SettingEditorKind.MultilineText ? "Remove the special characters." : "Use one line, without special characters.";
                }
                else if (text.Length == 0)
                {
                    value = null;
                }
                else if (type == typeof(string))
                {
                    value = text;
                }
                else
                {
                    try
                    {
                        value = TypeDescriptor.GetConverter(type).ConvertFromInvariantString(text);
                    }
                    catch (Exception ex) when (ex is FormatException or NotSupportedException or ArgumentException)
                    {
                        message = "That value isn't in the right format.";
                    }
                }

                break;
        }

        if (message is not null)
        {
            errors.Add(new SettingFieldError(path, message));
            return false;
        }

        return true;
    }

    /// <summary>A value in a few words, for "Default: ..." and the audit log.</summary>
    public static string? Describe(SettingDescriptor setting, JsonNode? value) => value switch
    {
        null => null,
        JsonArray { Count: 0 } => "None",
        JsonArray items when setting.Kind == SettingKind.GroupList => items.Count == 1 ? "1 item" : $"{items.Count} items",
        JsonArray items => string.Join(", ", items.Select(Text)),
        JsonObject => null,
        JsonValue flag when setting.Kind == SettingKind.Toggle => flag.GetValue<bool>() ? "On" : "Off",
        JsonValue choice when setting.Kind == SettingKind.Choice =>
            setting.Choices?.FirstOrDefault(option => option.Value == choice.GetValue<string>())?.Label ?? choice.GetValue<string>(),
        JsonValue span when setting.Kind == SettingKind.Duration && TimeSpan.TryParseExact(span.GetValue<string>(), "c", CultureInfo.InvariantCulture, out var time) => Duration(time),
        JsonValue text when text.GetValueKind() == JsonValueKind.String => text.GetValue<string>() is { Length: > 0 } words ? words : null,
        _ => value.ToJsonString(),
    };

    private static string? Text(JsonNode? node) => node is JsonValue value && value.TryGetValue<string>(out var text) ? text : node?.ToJsonString();

    /// <summary>"15 minutes", "1 hour 30 minutes".</summary>
    internal static string Duration(TimeSpan time)
    {
        if (time == TimeSpan.Zero)
        {
            return "None";
        }

        var parts = new List<string>();
        Add(time.Days, "day");
        Add(time.Hours, "hour");
        Add(time.Minutes, "minute");
        Add(time.Seconds, "second");
        return string.Join(' ', parts);

        void Add(int count, string unit)
        {
            if (count > 0)
            {
                parts.Add(count == 1 ? $"1 {unit}" : $"{count} {unit}s");
            }
        }
    }

    public static string Path(string prefix, string key) => prefix.Length == 0 ? key : $"{prefix}.{key}";
}
