namespace Ship.Broker.Core.Setup;

/// <summary>What <see cref="ISetupDirectory.CheckCallerAsync"/> found out about the person finishing setup.</summary>
public sealed record SetupCallerCheck(SetupAdministrator Administrator, SetupGroupMembership Group);
