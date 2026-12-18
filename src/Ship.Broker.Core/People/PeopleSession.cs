namespace Ship.Broker.Core.People;

/// <summary>A signed-in user allowed to search people, and the policy as it applies to this request.</summary>
public sealed record PeopleSession(DirectoryAccount Account, PeopleScope Scope);
