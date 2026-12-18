namespace Ship.Broker.Core.Admin;

/// <summary>What <see cref="AdminGate.CheckAsync"/> found out about a session.</summary>
public enum AdminAccess
{
    InvalidSession,
    ConsoleDisabled,
    NotAdmin,
    Admin,

    /// <summary>An admin, but the request came from outside <see cref="AdminPolicy.AllowedNetworks"/> (or from an unknown address).</summary>
    OutsideNetwork,
}
