using System.Security.Cryptography;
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
