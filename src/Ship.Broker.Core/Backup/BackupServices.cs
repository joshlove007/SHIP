using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Backup;

public static class BackupServices
{
    /// <summary>
    /// Encrypted backups and their Settings page, for a host that registers an <see cref="IBackupSource"/> and runs
    /// <see cref="BackupWorker.RunAsync"/> in the background.
    /// </summary>
    public static IServiceCollection AddBackups(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<BackupPolicy>(policy, BackupPolicy.SectionName);
        services.AddSingleton<Backups>();
        services.AddSingleton<BackupWorker>();
        services.AddSingleton<ISettingsAction, BackupNowAction>();
        services.AddSingleton<ISettingsAction, BackupListAction>();
        services.AddSingleton<ISettingsNotice, BackupNotice>();
        return services;
    }
}
