using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Oidc;

/// <summary>
/// What Settings checks before saving the <c>OidcClients</c> section, beyond the section's own rules: no provider at all in
/// direct LDAP mode, where there's no key store (<see cref="IOidcKeyStore.IsAvailable"/>).
/// </summary>
public sealed partial class OidcClientsCheck(IOidcKeyStore store, ILogger<OidcClientsCheck> logger) : ISettingsCheck
{
    /// <summary>Why there's no provider in direct LDAP mode, for Settings and every refusal.</summary>
    public const string DirectLdapMessage =
        "Apps can't sign in with SHIP in direct LDAP mode. The container would hold both the directory's service account and the key " +
        "that signs for every app, so anyone who took it over could sign in to every app as anyone. Run the SHIP broker on a domain " +
        "controller to offer sign-in for apps.";

    public Task<IReadOnlyList<SettingFieldError>> CheckAsync(SettingsChange change, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(change);
        if (store.IsAvailable || !string.Equals(change.Section, OidcClientsPolicy.SectionName, StringComparison.OrdinalIgnoreCase) ||
            change.Policy is not OidcClientsPolicy { Issuer: not null })
        {
            return Task.FromResult<IReadOnlyList<SettingFieldError>>([]);
        }

        LogRefusedDirectLdap(logger, change.Admin.Account.SamAccountName);
        return Task.FromResult<IReadOnlyList<SettingFieldError>>([new SettingFieldError(nameof(OidcClientsPolicy.Issuer), DirectLdapMessage)]);
    }

    [LoggerMessage(EventId = 8414, Level = LogLevel.Warning, Message = "{Admin} tried to turn on sign-in with SHIP for apps, which direct LDAP mode refuses.")]
    private static partial void LogRefusedDirectLdap(ILogger logger, string admin);
}

/// <summary>At the top of Settings, Apps in direct LDAP mode: why there's no provider.</summary>
public sealed class OidcClientsNotice(IOidcKeyStore store) : ISettingsNotice
{
    public string Section => OidcClientsPolicy.SectionName;

    public string? Warning => store.IsAvailable ? null : OidcClientsCheck.DirectLdapMessage;
}
