using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Ship.Broker.Core.Alerts;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Notifications;

internal static class NotificationServices
{
    /// <summary>
    /// Security notices and password expiry reminders. The host registers an <see cref="INotificationDirectory"/>, runs
    /// <see cref="NotificationWorker.RunAsync"/> in the background for as long as it runs, and may register an
    /// <see cref="IReminderStateStore"/> (otherwise which reminders went out is only kept in memory).
    /// </summary>
    public static IServiceCollection AddNotifications(this IServiceCollection services, IConfiguration policy)
    {
        services.AddBrokerPolicy<NotificationsPolicy>(policy, NotificationsPolicy.SectionName);
        services.TryAddSingleton<IReminderStateStore, InMemoryReminderStateStore>();
        services.AddSingleton<NotificationOutbox>();
        services.AddSingleton<SecurityNotices>();
        services.AddSingleton<SecurityNoticeSender>();
        services.AddSingleton<ExpiryReminders>();
        services.AddSingleton<LockoutNotices>();
        services.AddSingleton<NotificationWorker>();
        services.AddBrokerPolicy<AdminAlertsPolicy>(policy, AdminAlertsPolicy.SectionName);
        services.TryAddSingleton(_ => new AlertStateStore(new InMemoryReminderStateStore()));
        services.TryAddSingleton<RecoveryRefusals>();
        services.AddSingleton<AdminAlerts>();
        services.AddSingleton<IBrokerOperation, OfflineAlertsOperation>();
        services.AddSingleton<IBrokerOperation, NewSignInNoticeOperation>();
        services.AddSingleton<ISettingsAction, ReminderPreviewAction>();
        services.AddSingleton<ISettingsAction, ReminderRunAction>();
        services.AddSingleton<ISettingsCheck, ReminderGroupCheck>();
        return services;
    }
}
