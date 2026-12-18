namespace Ship.Broker.Core.Sessions;

/// <summary>A signed-in account and the ticket that proved it.</summary>
public sealed record ResolvedSession(DirectoryAccount Account, SessionTicket Ticket);
