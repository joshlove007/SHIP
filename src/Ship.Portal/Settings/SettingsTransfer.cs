using System.Text.Json;
using System.Text.Json.Nodes;
using Ship.Channel;
using Ship.Portal.Components.Settings;

namespace Ship.Portal.Settings;

/// <summary>One setting an imported file would change.</summary>
/// <param name="Value">What the file says, as it goes to the broker.</param>
/// <param name="Detail">The new value in full, for lists and groups that <paramref name="NewText"/> only counts.</param>
internal sealed record SettingsTransferChange(
    string Section, string SectionTitle, string Version, string Setting, string Label, string OldText, string NewText, string? Detail, JsonNode? Value)
{
    public string Id => $"{Section}.{Setting}";
}

/// <summary>What an imported file would do, and what in it is left out.</summary>
internal sealed record SettingsTransferPreview(IReadOnlyList<SettingsTransferChange> Changes, IReadOnlyList<string> Notes);

/// <summary>
/// Settings as a file: the broker's own settings as an admin sees them, so never a password, key or token (those are
/// write-only and the broker doesn't hand them out). The portal's look and Home mode, and the broker connection, aren't
/// part of it. Importing compares the file with what's there now and saves the picked differences with the normal checks.
/// </summary>
internal static class SettingsTransfer
{
    public const string Format = "ship-settings";

    public const int Version = 1;

    public const int MaxBytes = 1024 * 1024;

    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };

    /// <summary>The file for <paramref name="overview"/>. Sections the broker can't read have no values and are left out.</summary>
    public static byte[] Export(SettingsOverview overview, DateTimeOffset now)
    {
        var sections = new JsonObject();
        foreach (var section in overview.Details.Where(section => section.CanSave))
        {
            var values = new JsonObject();
            foreach (var field in section.Fields.Where(field => field.Kind != SettingKind.Secret))
            {
                values[field.Key] = SettingValueText.ToNode(field.Value);
            }

            sections[section.Key] = values;
        }

        var file = new JsonObject
        {
            ["format"] = Format,
            ["version"] = Version,
            ["exported"] = now.UtcDateTime,
            ["sections"] = sections,
        };
        return System.Text.Encoding.UTF8.GetBytes(file.ToJsonString(Indented));
    }

    /// <summary>The differences between <paramref name="file"/> and <paramref name="overview"/>, or why it can't be read.</summary>
    public static (SettingsTransferPreview? Preview, string? Problem) Compare(ReadOnlyMemory<byte> file, SettingsOverview overview)
    {
        const string NotOurs = "This isn't a SHIP settings file.";
        JsonObject? sections;
        try
        {
            var bytes = file.Span;
            if (bytes.StartsWith(System.Text.Encoding.UTF8.Preamble))
            {
                bytes = bytes[System.Text.Encoding.UTF8.Preamble.Length..];
            }

            if (bytes.Length > MaxBytes || JsonNode.Parse(bytes, documentOptions: new JsonDocumentOptions { MaxDepth = 32 }) is not JsonObject root ||
                root["format"] is not JsonValue format || !format.TryGetValue<string>(out var name) || name != Format)
            {
                return (null, NotOurs);
            }

            if (root["version"] is not JsonValue number || !number.TryGetValue<int>(out var version) || version != Version)
            {
                return (null, "This file is from another version of SHIP's settings format.");
            }

            sections = root["sections"] as JsonObject;
            if (sections is null)
            {
                return (null, NotOurs);
            }

            var changes = new List<SettingsTransferChange>();
            var notes = new List<string>();
            foreach (var (key, node) in sections)
            {
                var section = overview.Details.FirstOrDefault(candidate => string.Equals(candidate.Key, key, StringComparison.Ordinal));
                if (section is null)
                {
                    notes.Add($"{key}: this broker has no such section.");
                    continue;
                }

                if (!section.CanSave)
                {
                    notes.Add($"{section.Title}: the broker can't read it now, so it can't be compared or saved.");
                    continue;
                }

                if (node is not JsonObject values)
                {
                    notes.Add($"{section.Title}: not in the expected form.");
                    continue;
                }

                foreach (var (setting, value) in values)
                {
                    var field = section.Fields.FirstOrDefault(candidate => candidate.Kind != SettingKind.Secret && string.Equals(candidate.Key, setting, StringComparison.Ordinal));
                    if (field is null)
                    {
                        notes.Add($"{section.Title}: no setting {setting} here.");
                        continue;
                    }

                    var current = SettingValueText.ToNode(field.Value);
                    if (JsonNode.DeepEquals(current, value))
                    {
                        continue;
                    }

                    var detail = field.Kind is SettingKind.Group or SettingKind.GroupList ? value?.ToJsonString(Indented) : null;
                    changes.Add(new SettingsTransferChange(
                        section.Key, section.Title, section.Version, field.Key, field.Label,
                        SettingValueText.Describe(field, current), SettingValueText.Describe(field, value), detail, value?.DeepClone()));
                }
            }

            return (new SettingsTransferPreview(changes, notes), null);
        }
        // A duplicate property name throws ArgumentException when the object is first read; a value of the wrong kind, InvalidOperationException.
        catch (Exception ex) when (ex is JsonException or ArgumentException or InvalidOperationException or FormatException)
        {
            return (null, NotOurs);
        }
    }

    /// <summary>The order sections are saved in: who may use SHIP's console last, so a change there can't stop the rest.</summary>
    public static IEnumerable<IGrouping<string, SettingsTransferChange>> InSaveOrder(IEnumerable<SettingsTransferChange> changes) =>
        changes.GroupBy(change => change.Section, StringComparer.Ordinal).OrderBy(group => group.Key == "Admin" ? 1 : 0);
}
