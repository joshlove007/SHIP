using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Alerts;

/// <summary>Where the group members last seen are kept, so a change made while the broker was stopped is still noticed.</summary>
public sealed record AlertStateStore(IReminderStateStore Store);

/// <summary>The webhook signing secret, in the host's write-only secret files.</summary>
public sealed class AlertWebhookSecret(IMailPasswordStore store) : ISettingSecret
{
    private const string Endpoint = "admin-alerts-webhook";

    public string Section => AdminAlertsPolicy.SectionName;

    public string Setting => nameof(AdminAlertsPolicy.WebhookSecret);

    public bool IsSet => store.Exists;

    public void Save(string value, object policy) => store.Save(value, Endpoint);

    public void Clear() => store.Delete();

    public string? Problem(string value) => value is { Length: >= 16 and <= 200 } ? null : "Use 16 to 200 characters.";

    public string? Read() => store.Load()?.Password;
}

public static class AlertServices
{
    /// <summary>Where the host keeps the webhook's signing secret, in the SMTP password's format. Without this there's no webhook.</summary>
    public static IServiceCollection AddAlertWebhookSecret(this IServiceCollection services, IMailPasswordStore store)
    {
        var secret = new AlertWebhookSecret(store);
        services.AddSingleton(secret);
        services.AddSingleton<ISettingSecret>(secret);
        return services;
    }
}

/// <summary>Counts refused password recovery attempts, from the events SHIP logs about them.</summary>
public sealed class RecoveryRefusals(TimeProvider timeProvider)
{
    private const int MaxKept = 20_000;
    private readonly Lock _gate = new();
    private readonly Queue<DateTimeOffset> _at = new();

    public static bool Counts(int eventId) => eventId is 6002 or 6005 or 6007 or 6008 or 6014 or 6102 or 6414;

    public void Record()
    {
        lock (_gate)
        {
            _at.Enqueue(timeProvider.GetUtcNow());
            if (_at.Count > MaxKept)
            {
                _at.Dequeue();
            }
        }
    }

    public int Since(DateTimeOffset since)
    {
        lock (_gate)
        {
            return _at.Count(at => at >= since);
        }
    }
}
