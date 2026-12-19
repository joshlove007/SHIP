using System.Text.Json.Serialization;

namespace Ship.Broker.Core.Notifications;

/// <summary>One reminder that went out (<see cref="ReminderState"/>).</summary>
/// <param name="PasswordLastSet">When the password the reminder was about was set.</param>
/// <param name="Days">The number of days the reminder was for.</param>
/// <param name="To">
/// The addresses that got it, as <see cref="ReminderState.AddressKey"/>s, so a run retries only the ones still missing.
/// Null in records written before addresses were tracked: those count as sent to every address.
/// </param>
public sealed record ReminderRecord(
    [property: JsonRequired] DateTimeOffset PasswordLastSet,
    [property: JsonRequired] int Days,
    [property: JsonRequired] DateTimeOffset SentAt,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<string>? To = null);
