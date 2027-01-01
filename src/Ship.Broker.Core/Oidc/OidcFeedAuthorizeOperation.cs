using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.DirectoryFeed;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Oidc;

/// <summary>
/// <see cref="OidcOperations.AuthorizeFeed"/>: the client credentials grant for the directory feed. The app's secret is compared
/// with its stored hash in constant time (an unknown app costs the same hash), and only then does it matter whether an admin turned
/// the feed on for it: an app with the right secret and the feed off is told so (and it's audited), and one with the feed on gets the
/// broker's proof. Turning the feed off ends the next token here, and every read after it.
/// </summary>
public sealed partial class OidcFeedAuthorizeOperation(
    IOidcKeyStore store, IOptionsMonitor<OidcClientsPolicy> policy, DirectoryFeedProofs proofs, ILogger<OidcFeedAuthorizeOperation> logger) : IBrokerOperation
{
    private const int MaxSecretLength = 256;

    public string Name => OidcOperations.AuthorizeFeed;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<OidcFeedAuthorizeRequest>(request, out var input) ||
            input.ClientId is not { Length: > 0 and <= OidcClient.MaxClientIdLength } clientId || clientId.Any(char.IsControl) ||
            input.Secret is not { Length: > 0 and <= MaxSecretLength } secret ||
            input.Scope is not (null or Ship.Channel.OidcGrantScopes.DirectoryRead or Ship.Channel.OidcGrantScopes.SessionActivity))
        {
            return Task.FromResult(BrokerRequests.InvalidRequest(request));
        }

        if (OidcProvider.Refusal(request, store, policy, out var settings) is { } refused)
        {
            return Task.FromResult(refused);
        }

        var client = settings!.Find(clientId);
        var given = SHA256.HashData(Encoding.UTF8.GetBytes(secret));
        var stored = client?.ClientSecretHash is { Length: 64 } hash ? Convert.FromHexString(hash) : new byte[given.Length];
        if (client is null || !CryptographicOperations.FixedTimeEquals(given, stored))
        {
            LogBadSecret(logger, clientId);
            return Task.FromResult(BrokerResponse.Fail(request.Id, OidcErrorCodes.InvalidClient, "The client ID or secret isn't right."));
        }

        if (input.Scope == Ship.Channel.OidcGrantScopes.SessionActivity)
        {
            if (!client.SessionActivity)
            {
                LogSessionActivityNotAllowed(logger, clientId);
                return Task.FromResult(BrokerResponse.Fail(request.Id, OidcErrorCodes.SessionActivityNotAllowed, "An admin hasn't turned \"Keep SHIP sign-ins alive\" on for this app."));
            }

            return Task.FromResult(BrokerResponse.Ok(request.Id, new OidcFeedAuthorizeResult(clientId, proofs.Issue(SessionActivityProof(clientId)))));
        }

        if (!client.DirectoryFeed)
        {
            LogNotAllowed(logger, clientId);
            return Task.FromResult(BrokerResponse.Fail(request.Id, OidcErrorCodes.FeedNotAllowed, "An admin hasn't turned the directory feed on for this app."));
        }

        LogGranted(logger, clientId);
        return Task.FromResult(BrokerResponse.Ok(request.Id, new OidcFeedAuthorizeResult(clientId, proofs.Issue(clientId))));
    }

    /// <summary>What a session activity proof is issued for, kept apart from the feed's: a feed proof never checks out here.</summary>
    public static string SessionActivityProof(string clientId) => "session-activity:" + clientId;

    [LoggerMessage(EventId = 8461, Level = LogLevel.Warning, Message = "The app {Client} asked to keep SHIP sign-ins alive with its right secret, but an admin hasn't turned that on for it.")]
    private static partial void LogSessionActivityNotAllowed(ILogger logger, string client);

    [LoggerMessage(EventId = 8452, Level = LogLevel.Information, Message = "The app {Client} was given a token for the read-only directory feed.")]
    private static partial void LogGranted(ILogger logger, string client);

    [LoggerMessage(EventId = 8453, Level = LogLevel.Warning, Message = "The app {Client} asked for the directory feed with its right secret, but an admin hasn't turned the feed on for it.")]
    private static partial void LogNotAllowed(ILogger logger, string client);

    [LoggerMessage(EventId = 8454, Level = LogLevel.Warning, Message = "The token endpoint refused a client secret for the directory feed of the app {Client}.")]
    private static partial void LogBadSecret(ILogger logger, string client);
}
