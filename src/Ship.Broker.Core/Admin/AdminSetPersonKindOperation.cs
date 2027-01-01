using Ship.Broker.Core.DirectoryFeed;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// <see cref="AdminOperations.SetPersonKind"/>: an admin's "This is a person" or "Not a person" for the directory feed (C24 1.1
/// kind), or back to SHIP's own rules. Audited like any change to a user (events 7001 and 7002), with the same rules for
/// protected accounts and recent sign-ins. It changes nothing in the directory and nobody's access: apps only show it.
/// </summary>
public sealed class AdminSetPersonKindOperation(AdminActions actions, PersonKinds kinds, DirectoryFeed.DirectoryFeed feed) : IBrokerOperation
{
    public string Name => AdminOperations.SetPersonKind;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminPersonKindRequest>(request, out var input))
        {
            return Task.FromResult(BrokerRequests.InvalidRequest(request));
        }

        var action = input.Person switch
        {
            true => "mark as a person for other apps",
            false => "mark as not a person for other apps",
            null => "let SHIP decide whether it's a person for other apps",
        };
        return actions.RunAsync(request, input.Session, input.Target, action, alwaysNeedsRecentSignIn: false, check: null,
            screen: (_, _, _) => Task.FromResult(kinds.Unreadable() is { } problem
                ? new AdminActions.Refusal(
                    request => BrokerResponse.Fail(request.Id, AdminErrorCodes.StateUnreadable,
                        "SHIP's saved person choices (person-kinds.json in the broker's data folder) can't be read, so nothing was changed. Restore the file from a backup, or remove it to start over."),
                    "person-kinds.json can't be read: " + problem)
                : null),
            (_, user, _) =>
            {
                // A file that can't be read or written throws: AdminActions audits the refusal and the broker logs the error.
                kinds.SetChoice(user.Summary.Id, input.Person);

                // Apps' next feed call reads again, so the change goes out in their next changes.
                feed.Expire();
                return Task.FromResult(AdminChangeOutcome.Done);
            },
            cancellationToken);
    }
}
