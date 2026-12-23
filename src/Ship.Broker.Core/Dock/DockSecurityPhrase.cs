using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Ship.Broker.Core.Settings;
using Ship.Core.Passwords;

namespace Ship.Broker.Core.Dock;

/// <summary>
/// The security phrase of a portal where everything works (Dock 1.3): a few random words SHIP shows on its trust pages inside
/// that portal, which the portal can't know, so a look-alike stands out. SHIP picks one; an admin may change it in Settings,
/// Docking. Never sent to the portal.
/// </summary>
internal static class DockSecurityPhrase
{
    public static string New()
    {
        var words = Passphrase.Vocabulary;
        return string.Join(' ', Enumerable.Range(0, 3).Select(_ => words[RandomNumberGenerator.GetInt32(words.Count)].ToLowerInvariant()));
    }
}

/// <summary>
/// Gives a portal where everything works but that has no phrase one, when the broker starts and after a hand edit. Until it
/// has one, everything doesn't work inside it (<see cref="DockHostsOperation"/>).
/// </summary>
internal sealed class DockSecurityPhraseUpgrade : ISettingsUpgrade
{
    public string Section => DockPolicy.SectionName;

    public bool AfterEdits => true;

    public Action? Upgrade(JsonObject section)
    {
        ArgumentNullException.ThrowIfNull(section);
        if (PolicyJson.FindKey(section, nameof(DockPolicy.Hosts)) is not { } key || section[key] is not JsonArray hosts)
        {
            return null;
        }

        var changed = false;
        foreach (var host in hosts.OfType<JsonObject>())
        {
            var phraseKey = PolicyJson.FindKey(host, nameof(DockHost.SecurityPhrase));
            var phrase = phraseKey is null ? null : host[phraseKey];
            if (PolicyJson.FindKey(host, nameof(DockHost.FullApp)) is { } full && host[full]?.GetValueKind() == JsonValueKind.True &&
                (phrase is null || (phrase.GetValueKind() == JsonValueKind.String && string.IsNullOrWhiteSpace(phrase.GetValue<string>()))))
            {
                host[phraseKey ?? nameof(DockHost.SecurityPhrase)] = DockSecurityPhrase.New();
                changed = true;
            }
        }

        return changed ? static () => { } : null;
    }
}

/// <summary>Gives every portal where everything works a phrase as the section is saved (pairing, or Settings).</summary>
internal sealed class DockSecurityPhraseCheck : ISettingsCheck
{
    public Task<IReadOnlyList<Ship.Channel.SettingFieldError>> CheckAsync(SettingsChange change, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(change);
        if (change.Policy is DockPolicy policy)
        {
            foreach (var host in policy.Hosts.Where(host => host is { FullApp: true } && string.IsNullOrWhiteSpace(host.SecurityPhrase)))
            {
                host.SecurityPhrase = DockSecurityPhrase.New();
            }
        }

        return Task.FromResult<IReadOnlyList<Ship.Channel.SettingFieldError>>([]);
    }
}
