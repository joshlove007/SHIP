namespace Ship.Broker.Core.Admin;

/// <summary>What <see cref="AdminGate.CheckAsync"/> found out about a session.</summary>
public enum AdminAccess
{
    InvalidSession,
    ConsoleDisabled,
    NotAdmin,
    Admin,
}
