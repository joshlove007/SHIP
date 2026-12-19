using System.Text.Json.Nodes;
using Ship.Channel;
using Ship.Portal.Components.Settings;

namespace Ship.Portal.Components.Setup;

/// <summary>
/// A setup wizard step's copy of one Settings section, as its body edits it: the same draft, checks and save as the section's
/// page in Settings, with only the settings the step asks about shown.
/// </summary>
public sealed class WizardDraft
{
    private readonly SettingsSection _details;
    private readonly JsonObject _values;
    private readonly SettingsEditState _state;

    internal WizardDraft(SettingsSection details, JsonObject values, SettingsEditState state)
    {
        _details = details;
        _values = values;
        _state = state;
    }

    public SettingsSection Details => _details;

    public JsonObject Values => _values;

    internal SettingsEditState State => _state;

    public bool Disabled => _state.Disabled;

    public SettingField? Field(string key) =>
        _details.Fields.FirstOrDefault(field => string.Equals(field.Key, key, StringComparison.OrdinalIgnoreCase));

    public string? Text(string key) => SettingValueText.Text(_values[key]);

    public bool IsOn(string key) => _values[key] is JsonValue value && value.TryGetValue<bool>(out var on) && on;

    public IReadOnlyList<string> List(string key) =>
        _values[key] is JsonArray items ? [.. items.Select(SettingValueText.Text).OfType<string>()] : [];

    public void Set(string key, JsonNode? value)
    {
        _values[key] = value;
        _state.NotifyChanged(key);
    }
}
