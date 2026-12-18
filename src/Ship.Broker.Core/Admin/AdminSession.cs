using Ship.Broker.Core.Sessions;

namespace Ship.Broker.Core.Admin;

/// <summary>A session that passed the admin check.</summary>
public sealed record AdminSession(DirectoryAccount Account, SessionTicket Ticket);
