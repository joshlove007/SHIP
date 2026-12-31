using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Family;
using Ship.Broker.Core.Helpdesk;
using Ship.Broker.Core.Passkeys;
using Ship.Broker.Core.Profile;
using Ship.Broker.Core.PushChannels;
using Ship.Broker.Core.Questions;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Backup;

/// <summary>The policy a restore writes, and what it kept from the one that was there.</summary>
/// <param name="Kept">Sections whose "Confirm it's you" settings are stronger now than in the backup, so they stayed.</param>
/// <param name="NotCompared">Sections of the policy there now that can't be read, so the backup's went in unchanged.</param>
public sealed record RestoredPolicyResult(byte[] Content, IReadOnlyList<string> Kept, IReadOnlyList<string> NotCompared)
{
    /// <summary>What the restore tells the person running it.</summary>
    public IReadOnlyList<string> Notes()
    {
        var notes = new List<string>();
        if (Kept.Count > 0)
        {
            notes.Add($"Your stronger \"Confirm it's you\" choices were kept ({string.Join(", ", Kept)}); the backup's weaker ones weren't applied. Change them in Settings if you want the older ones.");
        }

        if (NotCompared.Count > 0)
        {
            notes.Add($"What was here couldn't be read, so its \"Confirm it's you\" choices weren't compared ({string.Join(", ", NotCompared)}). Check them in Settings.");
        }

        return notes;
    }
}

/// <summary>
/// Like a settings import, a restore never makes SHIP ask to confirm it's you less often than it does now: the switch, the
/// hours, each group's choice and each feature's own "how recent" limit keep whichever is stronger. Everything else is the
/// backup's. With no policy.json there now (a new computer), nobody has chosen anything, so the backup goes back as it was.
/// </summary>
public static class RestoredPolicy
{
    // Admin, and every section with its own limit (a test fails for one that's missing).
    internal static IReadOnlyList<(string Section, Func<object> New)> Sections { get; } =
    [
        (AdminPolicy.SectionName, () => new AdminPolicy()),
        (AuthenticatorPolicy.SectionName, () => new AuthenticatorPolicy()),
        (FamilyPolicy.SectionName, () => new FamilyPolicy()),
        (HelpdeskPolicy.SectionName, () => new HelpdeskPolicy()),
        (PasskeyPolicy.SectionName, () => new PasskeyPolicy()),
        (ProfilePolicy.SectionName, () => new ProfilePolicy()),
        (PushChannelsPolicy.SectionName, () => new PushChannelsPolicy()),
        (SecurityQuestionsPolicy.SectionName, () => new SecurityQuestionsPolicy()),
    ];

    public static RestoredPolicyResult KeepStronger(byte[] backup, byte[] current)
    {
        ArgumentNullException.ThrowIfNull(backup);
        ArgumentNullException.ThrowIfNull(current);
        var kept = new List<string>();
        var notCompared = new List<string>();

        // A backup that isn't a readable policy is restored as it is: the broker then refuses everything.
        if (!PolicyJson.TryParse(Text(backup), out var document, out _))
        {
            return new(backup, kept, notCompared);
        }

        if (!PolicyJson.TryParse(Text(current), out var now, out _))
        {
            return new(backup, kept, [BrokerPolicy.FileName]);
        }

        var before = BrokerPolicy.Parse(Text(current));
        var restored = BrokerPolicy.Parse(Text(backup));
        foreach (var (name, create) in Sections)
        {
            if (Read(before, name, create) is not { } there)
            {
                notCompared.Add(name);
                continue;
            }

            // A backup section that can't be read is refused by its features, which isn't weaker.
            if (Read(restored, name, create) is not { } merged || Read(restored, name, create) is not { } original ||
                !SettingsService.KeepStronger(there, merged))
            {
                continue;
            }

            Put(document, name, original, merged);
            kept.Add(name);
        }

        return new(kept.Count == 0 ? backup : Encoding.UTF8.GetBytes(PolicyJson.Serialize(document)), kept, notCompared);
    }

    // File.ReadAllText's reading: a byte order mark, which editors on Windows add, isn't part of the JSON.
    private static string Text(byte[] content)
    {
        using var reader = new StreamReader(new MemoryStream(content), Encoding.UTF8);
        return reader.ReadToEnd();
    }

    private static object? Read(IConfiguration policy, string name, Func<object> create)
    {
        var target = create();
        try
        {
            BrokerPolicy.Bind(policy, name, target);
        }
        catch (Exception ex) when (ex is InvalidOperationException or FormatException or ArgumentException or System.Reflection.TargetInvocationException)
        {
            return null;
        }

        return SettingValidation.Problem(name, SettingsSchema.Describe(target.GetType()), target) is null ? target : null;
    }

    // Writes only the settings the comparison changed, so the rest of the section stays as the backup wrote it.
    private static void Put(JsonObject document, string name, object original, object merged)
    {
        var section = PolicyJson.FindSection(document, name, out var keys) is JsonObject stored ? (JsonObject)stored.DeepClone() : [];
        foreach (var property in merged.GetType().GetProperties().Where(property => property.SetMethod is { IsPublic: true }))
        {
            var value = property.GetValue(merged);
            if (Equals(value, property.GetValue(original)) || value is not (bool or int or TimeSpan or Enum))
            {
                continue;
            }

            if (PolicyJson.FindKey(section, property.Name) is { } written)
            {
                section.Remove(written);
            }

            section[property.Name] = value switch
            {
                bool flag => JsonValue.Create(flag),
                int number => JsonValue.Create(number),
                _ => JsonValue.Create(Convert.ToString(value, CultureInfo.InvariantCulture)),
            };
        }

        // Flattened names (Admin:Group) are folded into the one object, as a save does.
        foreach (var key in keys)
        {
            document.Remove(key);
        }

        document[keys.FirstOrDefault(key => string.Equals(key, name, StringComparison.OrdinalIgnoreCase)) ?? name] = section;
    }
}
