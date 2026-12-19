namespace Ship.Broker.Core.Family;

/// <summary>Someone who changed a kid's hours: background writes for that kid run as them (S4U), checked again first.</summary>
/// <param name="Admin">They acted as an admin (the admin group decides), rather than as the kid's parent.</param>
public sealed record FamilyActor(string Sid, string Name, bool Admin);
