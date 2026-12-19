using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Sessions;

namespace Ship.Broker.Core.Family;

/// <summary>Someone acting on kids: a parent from My family, or an admin from the console's Family page.</summary>
/// <param name="Admin">The admin console's session when acting as an admin; null for a parent.</param>
public sealed record FamilySession(DirectoryAccount Account, SessionTicket Ticket, AdminSession? Admin)
{
    public bool IsAdmin => Admin is not null;

    public FamilyActor Actor => new(Account.Sid, Account.SamAccountName, IsAdmin);
}
