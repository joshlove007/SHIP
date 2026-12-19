using Ship.Channel;

namespace Ship.Broker.Core.Family;

/// <summary>One change to one kid, once every check passed: who, under which settings, the kid as read now and what SHIP remembers.</summary>
public sealed record FamilyChange(
    BrokerRequest Request, FamilySession Actor, FamilyPolicy Policy, TimeZoneInfo Zone, FamilyKidEntry Kid, FamilyState State, FamilyKidState KidState, DateTimeOffset Now);
