namespace Ship.Broker.Core.Recovery;

/// <summary>How a recovery profile uses one way of proving who you are.</summary>
public enum RecoveryMethodUse
{
    Off,

    /// <summary>Counts towards <see cref="RecoveryProfile.MinimumOptionalMethods"/>.</summary>
    Optional,

    Required,
}
