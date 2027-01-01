using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Oidc;

internal static class OidcServices
{
    /// <summary>
    /// SHIP as an OpenID Connect provider: the <c>OidcClients</c> section (the issuer and the app registry), the signing keys,
    /// client secrets and their operations, userinfo and sign-out. The host adds
    /// the key store (<see cref="IOidcKeyStore"/>; the machine key store on a DC); without one, as in direct LDAP mode, the
    /// provider is refused everywhere.
    /// </summary>
    public static IServiceCollection AddOidc(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<OidcClientsPolicy>(policy, OidcClientsPolicy.SectionName);
        services.TryAddSingleton<IOidcKeyStore, UnavailableOidcKeyStore>();
        services.AddSingleton<OidcKeyRing>();
        services.AddSingleton<OidcClientSecrets>();
        services.AddSingleton<ISettingsCheck, OidcClientsCheck>();
        services.AddSingleton<ISettingsNotice, OidcClientsNotice>();
        services.AddSingleton<ISettingsSaved, OidcClientsAudit>();
        services.AddSingleton<IBrokerOperation, OidcKeysOperation>();
        services.AddSingleton<IBrokerOperation, OidcClientSecretOperation>();
        services.AddOidcUserInfoOperations();
        services.AddSingleton<IBrokerOperation, OidcIdTokenOperation>();
        services.AddSingleton<IBrokerOperation, OidcLogoutTokenOperation>();
        services.AddSingleton<IBrokerOperation, OidcAuthorizeCheckOperation>();
        services.AddSingleton<IBrokerOperation, OidcClientAuthenticateOperation>();
        services.AddSingleton<Ship.Broker.Core.DirectoryFeed.DirectoryFeedProofs>();
        services.AddSingleton<IBrokerOperation, OidcFeedAuthorizeOperation>();
        services.AddSingleton<IBrokerOperation, OidcSessionActivityCheckOperation>();
        services.AddSingleton<IBrokerOperation>(provider => KeyChange(provider, OidcOperations.PrepareNextKey));
        services.AddSingleton<IBrokerOperation>(provider => KeyChange(provider, OidcOperations.SwitchKey));
        return services;
    }

    private static OidcKeyChangeOperation KeyChange(IServiceProvider provider, string name) => new(
        name,
        provider.GetRequiredService<IOidcKeyStore>(),
        provider.GetRequiredService<IOptionsMonitor<OidcClientsPolicy>>(),
        provider.GetRequiredService<OidcKeyRing>(),
        provider.GetRequiredService<AdminGate>(),
        provider.GetRequiredService<ILogger<OidcKeyChangeOperation>>());
}
