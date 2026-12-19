using Ship.Channel;

namespace Ship.Broker.Core.Family;

/// <summary>One change to one kid, once every check passed: who, under which settings, the kid as read now and what SHIP remembers.</summary>
/// <param name="Before">The state as read, before anything was added for this kid: what a change that fails puts back.</param>
public sealed record FamilyChange(
    BrokerRequest Request, FamilySession Actor, FamilyPolicy Policy, TimeZoneInfo Zone, FamilyKidEntry Kid, FamilyState State, FamilyKidState KidState, DateTimeOffset Now,
    string Before);
