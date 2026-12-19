namespace Ship.Broker.Core.Notifications;

/// <summary>What started a run of password expiry reminders, for the event log.</summary>
public enum ReminderTrigger
{
    /// <summary>The daily run at <see cref="NotificationsPolicy.ReminderTime"/>.</summary>
    Schedule,

    /// <summary>An admin chose "Send reminders now" in Settings.</summary>
    Settings,
}
