using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.Notifications;

/// <summary>
/// <see cref="NotificationOperations.NewSignIn"/>: the portal saw a sign-in from a browser it hadn't seen this account in.
/// The session ticket proves who signed in; the notice (if <see cref="NotificationsPolicy.NewSignIn"/> is on) goes to that
/// account's owner, within the hourly notice limits. Only the browser and system names are taken from the User-Agent.
/// </summary>
public sealed class NewSignInNoticeOperation(SessionResolver sessions, SecurityNotices notices) : IBrokerOperation
{
    public string Name => NotificationOperations.NewSignIn;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<NewSignInNoticeRequest>(request, out var input) || input.Session is null ||
            input.Browser is { Length: > NewSignInNoticeRequest.MaxBrowserLength } || input.Browser?.Any(char.IsControl) == true)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (await sessions.ResolveAsync(input.Session, cancellationToken) is not { } account)
        {
            return SessionResolver.InvalidSession(request);
        }

        notices.ByOwner(SecurityEvent.NewSignIn, account, request, NotificationMail.DescribeBrowser(input.Browser));
        return BrokerResponse.Ok(request.Id, new NewSignInNoticeResult());
    }
}
