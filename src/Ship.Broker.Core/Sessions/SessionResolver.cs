using Microsoft.Extensions.Options;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Sessions;

/// <summary>Turns a session ticket from the portal into the signed-in account, or null.</summary>
public sealed class SessionResolver(SessionTicketService tickets, IAccountDirectory directory, IOptionsMonitor<AdminPolicy> admin, ConfirmationStore confirmations)
{
    public const string InvalidSessionMessage = "Your session has ended. Sign in again.";

    /// <summary>The account behind a valid ticket, looked up again so a since-disabled account loses access at once.</summary>
    public async Task<DirectoryAccount?> ResolveAsync(SessionRequest? session, CancellationToken cancellationToken) =>
        (await ResolveSessionAsync(session, cancellationToken))?.Account;

    /// <summary>Like <see cref="ResolveAsync"/>, plus the ticket itself (for example to see how long ago the user signed in).</summary>
    public async Task<ResolvedSession?> ResolveSessionAsync(SessionRequest? session, CancellationToken cancellationToken)
    {
        if (session is null || tickets.Validate(session.Ticket, session.PortalSessionId) is not { } ticket)
        {
            return null;
        }

        var account = await directory.FindBySidAsync(ticket.Sid, cancellationToken);
        if (account is null || !AccountPolicy.CanSignIn(account))
        {
            return null;
        }

        AuditScope.SetActor(account);
        // Read per request, so a change applies to sessions already signed in.
        return new ResolvedSession(account, ticket with
        {
            Confirm = admin.CurrentOrNull(),
            ConfirmedAt = confirmations.LastFor(ticket.Sid, session.PortalSessionId, ticket.IssuedAt),
            Use = confirmations.UseFor(ticket.Sid, session.PortalSessionId),
        });
    }

    public static BrokerResponse InvalidSession(BrokerRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return BrokerResponse.Fail(request.Id, BrokerErrorCodes.InvalidSession, InvalidSessionMessage);
    }
}
