using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.Settings;

internal static class SettingsServices
{
    /// <summary>
    /// The Settings area. Sections come from every policy class bound with <see cref="BrokerPolicy.AddBrokerPolicy{TPolicy}"/>
    /// that is marked <see cref="SettingsSectionAttribute"/>; features add <see cref="ISettingsAction"/>s and
    /// <see cref="ISettingsCheck"/>s, and the host adds <see cref="ISettingSecret"/>s and an <see cref="ISettingsDirectory"/>.
    /// </summary>
    public static IServiceCollection AddSettings(this IServiceCollection services)
    {
        services.AddSingleton<SettingsService>();
        services.AddSingleton<IBrokerOperation, SettingsGetOperation>();
        services.AddSingleton<IBrokerOperation, SettingsUpdateOperation>();
        services.AddSingleton<IBrokerOperation, SettingsResetOperation>();
        services.AddSingleton<IBrokerOperation, SettingsActionOperation>();
        services.AddSingleton<IBrokerOperation, SettingsDirectorySearchOperation>();
        return services;
    }
}
