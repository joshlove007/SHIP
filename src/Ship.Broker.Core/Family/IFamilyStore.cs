namespace Ship.Broker.Core.Family;

/// <summary>Where family accounts keep their <see cref="FamilyState"/>: <c>family.json</c> in the broker's data folder, memory in tests.</summary>
public interface IFamilyStore
{
    /// <summary>The saved text, or null only when nothing was saved yet.</summary>
    /// <exception cref="IOException">It's there but can't be read.</exception>
    /// <exception cref="UnauthorizedAccessException">It's there but can't be read with these rights.</exception>
    string? Read();

    /// <summary>Replaces what's saved, in one step.</summary>
    void Write(string text);
}

