using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Oidc;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.DirectoryFeed;

/// <summary>
/// <see cref="DirectoryFeedOperations.Snapshot"/> and <see cref="DirectoryFeedOperations.Changes"/> (docs/directory-feed.md). The
/// portal holds the app's access token and may itself be compromised, so its word for which app is reading isn't enough: nothing is
/// read without the proof the broker issued when the app's secret checked out, and the app's registration is read as it is now, on
/// every call. An admin turning the feed off therefore ends it at once, and what the app sees comes from the broker's own record of
/// its allowed groups and group filter, never from the portal.
/// </summary>
public sealed partial class DirectoryFeedOperation(
    string name,
    IOidcKeyStore store,
    IOptionsMonitor<OidcClientsPolicy> policy,
    DirectoryFeedProofs proofs,
    DirectoryFeed feed,
    ILogger<DirectoryFeedOperation> logger) : IBrokerOperation
{
    public string Name => name;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        var snapshot = name == DirectoryFeedOperations.Snapshot;
        if (!BrokerRequests.TryRead<DirectoryFeedRequest>(request, out var input) ||
            input.ClientId is not { Length: > 0 and <= OidcClient.MaxClientIdLength } clientId || clientId.Any(char.IsControl) ||
            input.Limit is < 1 or > DirectoryFeed.MaxPageSize ||
            (snapshot ? input.Cursor is not null || input.Page is { Length: 0 or > 200 } : input.Page is not null || input.Cursor is not { Length: > 0 and <= 200 }))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (OidcProvider.Refusal(request, store, policy, out var settings) is { } refused)
        {
            return refused;
        }

        // The proof says the app asked for a token; the registration says an admin still allows it, as of this call.
        if (!proofs.Allows(input.Proof, clientId) || settings!.Find(clientId) is not { DirectoryFeed: true } client)
        {
            LogRefused(logger, clientId);
            return BrokerResponse.Fail(request.Id, DirectoryFeedErrorCodes.NotAllowed, "The directory feed isn't allowed for this app now.");
        }

        DirectoryFeed.Outcome outcome;
        try
        {
            var scope = DirectoryFeedScope.For(client);
            outcome = snapshot
                ? await feed.SnapshotAsync(scope, input.Page, input.Limit, cancellationToken)
                : await feed.ChangesAsync(scope, input.Cursor!, input.Limit, cancellationToken);
        }
        catch (DirectoryFeedGroupUnresolvedException)
        {
            return BrokerResponse.Fail(request.Id, DirectoryFeedErrorCodes.GroupUnresolved, "A group in the app's settings doesn't resolve to exactly one group.");
        }
        catch (DirectoryFeedUnreadableException)
        {
            return BrokerResponse.Fail(request.Id, DirectoryFeedErrorCodes.Unreadable, "SHIP couldn't read the directory completely.");
        }

        if (outcome.Page is not { } page)
        {
            return BrokerResponse.Fail(request.Id, outcome.ErrorCode ?? DirectoryFeedErrorCodes.ResyncRequired, "Start again with a snapshot.");
        }

        LogRead(logger, clientId, snapshot ? "snapshot" : "changes", page.Items.Count);
        return BrokerResponse.Ok(request.Id, page);
    }

    [LoggerMessage(EventId = 8455, Level = LogLevel.Information, Message = "The app {Client} read the directory feed ({Call}): {Count} items.")]
    private static partial void LogRead(ILogger logger, string client, string call, int count);

    [LoggerMessage(EventId = 8456, Level = LogLevel.Warning, Message = "The directory feed refused a read for the app {Client}: no live proof from its token, or an admin turned the feed off for it.")]
    private static partial void LogRefused(ILogger logger, string client);
}
