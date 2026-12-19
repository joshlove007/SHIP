using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>A user a helpdesk search found, with the DN the broker checks against the scope.</summary>
public sealed record HelpdeskFoundUser(AdminUserSummary Summary, string DistinguishedName);
