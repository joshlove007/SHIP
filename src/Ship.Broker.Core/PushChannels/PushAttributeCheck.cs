using Microsoft.Extensions.Options;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Questions;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.PushChannels;

/// <summary>
/// Keeps push destinations out of the attribute authenticators or security answers are kept in: confirming a push channel
/// would overwrite the authenticator (or the answers), and removing it would clear them. Checked both ways, whichever
/// section is saved. <see cref="PushChannelsPolicy"/> already refuses the default names; this covers the names in use.
/// </summary>
public sealed class PushAttributeCheck(
    IOptionsMonitor<PushChannelsPolicy> push, IOptionsMonitor<AuthenticatorPolicy> authenticator, IOptionsMonitor<SecurityQuestionsPolicy> questions) : ISettingsCheck
{
    public Task<IReadOnlyList<SettingFieldError>> CheckAsync(SettingsChange change, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(change);
        IReadOnlyList<SettingFieldError> errors = change.Policy switch
        {
            PushChannelsPolicy now => PushErrors(now),
            AuthenticatorPolicy now when Same(now.Attribute, push.CurrentOrNull()?.Attribute) =>
                [new SettingFieldError(nameof(AuthenticatorPolicy.Attribute), $"Push channels keep their destinations in {now.Attribute.Trim()}. Choose another attribute.")],
            SecurityQuestionsPolicy now when Same(now.Attribute, push.CurrentOrNull()?.Attribute) =>
                [new SettingFieldError(nameof(SecurityQuestionsPolicy.Attribute), $"Push channels keep their destinations in {now.Attribute.Trim()}. Choose another attribute.")],
            _ => [],
        };
        return Task.FromResult(errors);
    }

    /// <summary>Whether <paramref name="attribute"/> is the same attribute as <paramref name="other"/> (names are case-insensitive in LDAP).</summary>
    public static bool Same(string? attribute, string? other) =>
        attribute?.Trim() is { Length: > 0 } name && other?.Trim() is { Length: > 0 } otherName && string.Equals(name, otherName, StringComparison.OrdinalIgnoreCase);

    private List<SettingFieldError> PushErrors(PushChannelsPolicy now)
    {
        var errors = new List<SettingFieldError>();
        if (now.Attribute?.Trim() is not { Length: > 0 } attribute)
        {
            return errors;
        }

        var authenticatorNow = authenticator.CurrentOrNull();
        var questionsNow = questions.CurrentOrNull();
        if (Same(attribute, authenticatorNow?.Attribute))
        {
            errors.Add(new SettingFieldError(nameof(PushChannelsPolicy.Attribute), $"Authenticators are kept in {attribute}. Choose another attribute."));
        }
        else if (Same(attribute, questionsNow?.Attribute))
        {
            errors.Add(new SettingFieldError(nameof(PushChannelsPolicy.Attribute), $"Security answers are kept in {attribute}. Choose another attribute."));
        }
        else if (now.Storage == PushDestinationStorage.DirectoryAttribute && (authenticatorNow is null || questionsNow is null))
        {
            // Without knowing where those are kept, writing destinations to an attribute could overwrite them.
            errors.Add(new SettingFieldError(nameof(PushChannelsPolicy.Attribute),
                "The Authenticator or Security questions settings can't be read, so SHIP can't check this attribute isn't theirs. Fix them first, or keep SHIP's encrypted files."));
        }

        return errors;
    }
}
