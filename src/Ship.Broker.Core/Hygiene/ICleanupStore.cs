namespace Ship.Broker.Core.Hygiene;

/// <summary>
/// Where scheduled cleanup runs keep their state (<see cref="CleanupState"/>: when the last run was, who was warned, and the
/// latest reports): <c>cleanup.json</c> in the broker's data folder, memory in tests.
/// </summary>
public interface ICleanupStore
{
    /// <summary>The saved text, or null only when nothing was saved yet.</summary>
    /// <exception cref="IOException">It's there but can't be read.</exception>
    /// <exception cref="UnauthorizedAccessException">It's there but can't be read with these rights.</exception>
    string? Read();

    /// <summary>Replaces what's saved, in one step.</summary>
    void Write(string text);
}
