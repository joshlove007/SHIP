using Ship.Broker.Core.Sessions;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// A session that passed the admin check, with the client address the portal reported for the request (if any), and whether
/// the portal said it has no explicit trusted proxies, so it can't vouch for any address.
/// </summary>
/// <param name="AccountId">The admin's own objectGUID, which tells their account apart even where a SID can't be read; null when it couldn't be found.</param>
public sealed record AdminSession(DirectoryAccount Account, SessionTicket Ticket, string? ClientAddress = null, bool NoTrustedProxies = false, Guid? AccountId = null);
