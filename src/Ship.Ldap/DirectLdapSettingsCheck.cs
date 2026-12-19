using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.PushChannels;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Ldap;

/// <summary>
/// Settings that can't work safely in direct LDAP mode are refused when they're saved, with the reason: authenticators kept
/// in an attribute need a check of the user's own rights that only the broker (acting as the user) can make, and push
/// destinations kept in an attribute go through the same directory calls, which direct LDAP mode doesn't have.
/// </summary>
internal sealed class DirectLdapSettingsCheck : ISettingsCheck
{
    public Task<IReadOnlyList<SettingFieldError>> CheckAsync(SettingsChange change, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(change);
        IReadOnlyList<SettingFieldError> errors = change.Policy switch
        {
            AuthenticatorPolicy { Storage: AuthenticatorStorage.DirectoryAttribute } => [new SettingFieldError(nameof(AuthenticatorPolicy.Storage),
                "Direct LDAP mode can't keep authenticators in an attribute: without acting as each user it can't check that they can't change it themselves. Keep SHIP's encrypted files.")],
            PushChannelsPolicy { Storage: PushDestinationStorage.DirectoryAttribute } => [new SettingFieldError(nameof(PushChannelsPolicy.Storage),
                "Direct LDAP mode can't keep push destinations in an attribute. Keep SHIP's encrypted files.")],
            _ => [],
        };
        return Task.FromResult(errors);
    }
}