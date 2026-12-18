namespace Ship.Broker.Core.Profile;

/// <summary>What happened when <see cref="IProfileDirectory.WriteOwnAttributesAsync"/> wrote to the directory.</summary>
public enum DirectoryWriteOutcome
{
    Written,

    /// <summary>AD answered insufficientAccessRights. Nothing was written.</summary>
    InsufficientRights,

    /// <summary>AD refused the values themselves (a constraint or size limit). Nothing was written.</summary>
    Refused,
}
