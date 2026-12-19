using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.PushChannels;

public static class PushChannelServices
{
    /// <summary>
    /// Where the host keeps the channels' tokens (ntfy, Pushover, Telegram), one store per channel, in the SMTP password's
    /// format. Adds the write-only token settings to Settings. Without this, those channels can't be given a token.
    /// </summary>
    /// <param name="open">Opens the store for a file name such as <c>push-ntfy-token.bin</c>.</param>
    public static IServiceCollection AddPushSecretStores(this IServiceCollection services, Func<string, IMailPasswordStore> open)
    {
        ArgumentNullException.ThrowIfNull(open);
        foreach (var kind in PushSecrets.Settings.Keys)
        {
            var store = open($"push-{kind.ToString().ToLowerInvariant()}-token.bin");
            services.AddSingleton(new PushSecretStore(kind, store));
            services.AddSingleton<ISettingSecret>(new PushSecretSetting(kind, store));
        }

        return services;
    }

    /// <summary>
    /// Push channels: confirming a destination in My profile, sending recovery codes and notices there. The host may register
    /// an <see cref="IPushDestinationStore"/> for <see cref="PushDestinationStorage.BrokerFiles"/> (without one, that storage
    /// refuses), a <see cref="PushHttp"/> (tests answer instead of the network), and the token stores
    /// (<see cref="AddPushSecretStores"/>).
    /// </summary>
    internal static IServiceCollection AddPushChannels(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<PushChannelsPolicy>(policy, PushChannelsPolicy.SectionName);
        services.TryAddSingleton(_ => new PushHttp());
        services.AddSingleton<PushSecrets>();
        services.AddSingleton<PushSender>();
        services.AddSingleton<PushDestinationSeal>();
        services.AddSingleton<IPushDestinationStore, DirectoryPushDestinationStore>();
        services.AddSingleton<PushDestinations>();
        services.AddSingleton<PushNotices>();
        services.AddSingleton<PushChannelAccess>();
        services.AddSingleton<IBrokerOperation, PushMineOperation>();
        services.AddSingleton<IBrokerOperation, PushSendCodeOperation>();
        services.AddSingleton<IBrokerOperation, PushConfirmOperation>();
        services.AddSingleton<IBrokerOperation, PushRemoveOperation>();
        services.AddSingleton<ISettingsCheck, PushEndpointCheck>();
        services.AddSingleton<ISettingsCheck, PushAttributeCheck>();
        return services;
    }
}
