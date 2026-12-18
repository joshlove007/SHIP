namespace Ship.Broker.Core.Notifications;

/// <summary>
/// Where the broker remembers which reminders went out (<see cref="ReminderState"/>): a file on a DC or in direct LDAP mode,
/// memory in tests.
/// </summary>
public interface IReminderStateStore
{
    /// <summary>The saved text, or null only when nothing was saved yet.</summary>
    /// <exception cref="IOException">It's there but can't be read.</exception>
    /// <exception cref="UnauthorizedAccessException">It's there but can't be read with these rights.</exception>
    string? Read();

    /// <summary>Replaces what's saved, in one step.</summary>
    void Write(string text);
}
