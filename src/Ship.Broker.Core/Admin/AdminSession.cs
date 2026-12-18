using Ship.Broker.Core.Sessions;

namespace Ship.Broker.Core.Admin;

/// <summary>A session that passed the admin check, with the client address the portal reported for the request (if any).</summary>
public sealed record AdminSession(DirectoryAccount Account, SessionTicket Ticket, string? ClientAddress = null);
