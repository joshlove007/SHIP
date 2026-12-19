namespace Ship.Broker.Core.Setup;

/// <summary>Whether the caller is in the chosen group, as <see cref="ISetupDirectory.CheckCallerAsync"/> found.</summary>
public enum SetupGroupMembership
{
    /// <summary>No group was given.</summary>
    NotAsked,

    /// <summary>The directory has no such group.</summary>
    NotFound,

    No,

    Yes,
}
