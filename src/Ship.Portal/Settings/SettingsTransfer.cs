using System.Text.Json;
using System.Text.Json.Nodes;
using Ship.Channel;
using Ship.Portal.Broker;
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

/// <summary>How an import went: one line per section, or why nothing was saved.</summary>
/// <param name="Stop">The error that ended it: before the first save when nothing is in <paramref name="Sections"/>.</param>
internal sealed record SettingsTransferOutcome(IReadOnlyList<(string Title, bool Saved, string? Problem)> Sections, string? Stop = null);

/// <summary>
/// Settings as a file: the broker's own settings as an admin sees them. Write-only secrets are never in it (the broker
/// doesn't hand them out), nor are the hashes of apps' client secrets (a broker only accepts hashes it made itself). Ordinary
/// settings go as they are, so a webhook address that carries its token is in it. The portal's look and Home mode, and the
/// broker connection, aren't part of it. Importing compares the file with what's there now and saves the picked differences with the normal checks.
/// </summary>
internal static class SettingsTransfer
{
    public const string Format = "ship-settings";

    public const int Version = 1;

    public const int MaxBytes = 1024 * 1024;

    public const string KeptStrongerNote = "Your stronger \"Confirm it's you\" choices were kept; the file's weaker ones weren't applied.";

    private const string AppsSection = "OidcClients";

    private const string AppsSetting = "Clients";

    private const string SecretHash = "ClientSecretHash";

    // In the file only: this app had a client secret, so whoever imports it where it has none makes a new one.
    private const string HadSecret = "HadSecret";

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

            if (section.Key == AppsSection && values[AppsSetting] is JsonArray apps)
            {
                foreach (var app in apps.OfType<JsonObject>())
                {
                    if (app[SecretHash] is not null)
                    {
                        app[HadSecret] = true;
                    }

                    app.Remove(SecretHash);
                }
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
                    var offered = value?.DeepClone();
                    if (section.Key == AppsSection && setting == AppsSetting)
                    {
                        KeepSecrets(offered, current, notes);
                    }

                    if (JsonNode.DeepEquals(current, offered))
                    {
                        continue;
                    }

                    var detail = field.Kind is SettingKind.Group or SettingKind.GroupList ? offered?.ToJsonString(Indented) : null;
                    changes.Add(new SettingsTransferChange(
                        section.Key, section.Title, section.Version, field.Key, field.Label,
                        SettingValueText.Describe(field, current), SettingValueText.Describe(field, offered), detail, offered));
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

    // Each app keeps the secret it has here, whatever the file says. One that had a secret and has none here needs a new one
    // (and can't read the directory feed until then).
    private static void KeepSecrets(JsonNode? offered, JsonNode? current, List<string> notes)
    {
        if (offered is not JsonArray apps)
        {
            return;
        }

        foreach (var app in apps.OfType<JsonObject>())
        {
            var id = SettingValueText.Text(app["ClientId"]);
            var here = (current as JsonArray)?.OfType<JsonObject>().FirstOrDefault(candidate => SettingValueText.Text(candidate["ClientId"]) == id);
            var had = app[HadSecret] is JsonValue flag && flag.TryGetValue<bool>(out var value) && value;
            app.Remove(HadSecret);
            app.Remove(SecretHash);
            if (here is not null && here.ContainsKey(SecretHash))
            {
                app[SecretHash] = here[SecretHash]?.DeepClone();
            }

            if (app[SecretHash] is not null)
            {
                continue;
            }

            var feed = app["DirectoryFeed"] is JsonValue on && on.TryGetValue<bool>(out var reads) && reads;
            if (feed)
            {
                app["DirectoryFeed"] = false;
            }

            // Keeping sign-ins alive needs the secret too (C30).
            var alive = app["SessionActivity"] is JsonValue keeps && keeps.TryGetValue<bool>(out var keeping) && keeping;
            if (alive)
            {
                app["SessionActivity"] = false;
            }

            if (had || feed || alive)
            {
                var back = (feed, alive) switch
                {
                    (true, true) => ", then turn its directory feed and \"Keep SHIP sign-ins alive\" back on.",
                    (true, false) => ", then turn its directory feed back on.",
                    (false, true) => ", then turn \"Keep SHIP sign-ins alive\" back on.",
                    _ => ".",
                };
                notes.Add($"{id}: new secret needed. After saving, use New secret on Apps that sign in with SHIP and give it to the app" + back);
            }
        }
    }

    /// <summary>
    /// Saves <paramref name="picked"/>, a section at a time. Every section is asked about first, so when any of them needs a
    /// newer sign-in (<c>ReauthenticationRequired</c>), nothing at all is written.
    /// </summary>
    /// <param name="stillAllowed">Asked before each save: inside a home portal's frame, whether its host may still import.</param>
    public static async Task<SettingsTransferOutcome> ApplyAsync(
        IReadOnlyCollection<SettingsTransferChange> picked,
        Func<string, Task<BrokerResult<SettingsOverview>>> read,
        Func<string, string, JsonElement, bool, Task<BrokerResult<SettingsUpdateResult>>> save,
        TimeProvider time,
        Func<bool> stillAllowed)
    {
        var sections = InSaveOrder(picked).ToList();
        var outcomes = new List<(string, bool, string?)>();

        // A margin, so the sign-in doesn't run out between the first save and the last.
        var needed = time.GetUtcNow() + TimeSpan.FromMinutes(1);
        foreach (var section in sections)
        {
            var result = await read(section.Key);
            if (result.Value is not { } overview)
            {
                return new SettingsTransferOutcome(outcomes, result.ErrorCode ?? BrokerErrorCodes.Unavailable);
            }

            if (overview.RecentSignInUntil is not { } until || until <= needed)
            {
                return new SettingsTransferOutcome(outcomes, AdminErrorCodes.ReauthenticationRequired);
            }
        }

        foreach (var section in sections)
        {
            var title = section.First().SectionTitle;
            if (!stillAllowed())
            {
                outcomes.Add((title, false, "This portal can't do this any more. The rest wasn't saved; open SHIP in its own window to go on."));
                break;
            }

            var values = new JsonObject();
            foreach (var change in section)
            {
                values[change.Setting] = change.Value?.DeepClone();
            }

            // Always as an import, so the broker never lets a file ask less often.
            var result = await save(section.Key, section.First().Version, JsonSerializer.SerializeToElement(values), true);
            if (result.Value is { Saved: true })
            {
                outcomes.Add((title, true, result.Value.KeptStronger ? KeptStrongerNote : null));
            }
            else if (result.Value is { Errors: { Count: > 0 } errors })
            {
                outcomes.Add((title, false, string.Join(" ", errors.Select(error => error.Field.Length == 0 ? error.Message : $"{error.Field}: {error.Message}"))));
            }
            else if (result.ErrorCode is AdminErrorCodes.ReauthenticationRequired or BrokerErrorCodes.InvalidSession or AdminErrorCodes.NotAdmin
                     or AdminErrorCodes.ConsoleDisabled or AdminErrorCodes.OutsideAllowedNetworks)
            {
                return new SettingsTransferOutcome(outcomes, result.ErrorCode);
            }
            else
            {
                outcomes.Add((title, false, Components.Common.ShipText.Describe(result.ErrorCode, result.ErrorMessage)));
            }
        }

        return new SettingsTransferOutcome(outcomes);
    }

    /// <summary>The order sections are saved in: who may use SHIP's console last, so a change there can't stop the rest.</summary>
    public static IEnumerable<IGrouping<string, SettingsTransferChange>> InSaveOrder(IEnumerable<SettingsTransferChange> changes) =>
        changes.GroupBy(change => change.Section, StringComparer.Ordinal).OrderBy(group => group.Key == "Admin" ? 1 : 0);
}
