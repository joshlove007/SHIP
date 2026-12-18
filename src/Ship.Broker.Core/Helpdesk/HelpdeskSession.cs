using Ship.Broker.Core.Sessions;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>A session that passed the helpdesk check.</summary>
public sealed record HelpdeskSession(DirectoryAccount Account, SessionTicket Ticket);
