namespace Ship.Broker.Core.People;

/// <summary>A person, their managers from the closest up to the top, and their direct reports, as the directory returned them.</summary>
public sealed record PersonRecord(PersonEntry Person, IReadOnlyList<PersonEntry> Managers, IReadOnlyList<PersonEntry> DirectReports);
