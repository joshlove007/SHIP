using System.Text.Json.Serialization;

namespace Ship.Broker.Core.Notifications;

/// <summary>One reminder that went out (<see cref="ReminderState"/>).</summary>
/// <param name="PasswordLastSet">When the password the reminder was about was set.</param>
/// <param name="Days">The number of days the reminder was for.</param>
public sealed record ReminderRecord(
    [property: JsonRequired] DateTimeOffset PasswordLastSet,
    [property: JsonRequired] int Days,
    [property: JsonRequired] DateTimeOffset SentAt);
