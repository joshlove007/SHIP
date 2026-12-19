using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.SecureAccount;

/// <summary>
/// <see cref="SessionOperations.SecureAccount"/>: someone opened a "Wasn't me" link and chose to secure the account. The
/// link is the proof; it's used up here, and the portal signs out every session of the account it names. Every refusal
/// gets the same answer, so a link tells its holder nothing it didn't already know.
/// </summary>
public sealed partial class SecureAccountOperation(SecureAccountLinks links, ILogger<SecureAccountOperation> logger) : IBrokerOperation
{
    public string Name => SessionOperations.SecureAccount;

    public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SecureAccountRequest>(request, out var input))
        {
            return Task.FromResult(BrokerRequests.InvalidRequest(request));
        }

        if (links.Redeem(input.Token, out var reason) is not { } account)
        {
            LogRefused(logger, reason);
            return Task.FromResult(BrokerResponse.Fail(request.Id, SessionErrorCodes.InvalidLink, "This link can't be used."));
        }

        // So the event shows in the account's own activity, not only in the full list.
        AuditScope.AddTarget(null, account.Sid);
        if (account.Repeated)
        {
            LogRepeated(logger, account.SamAccountName);
        }
        else
        {
            LogSecured(logger, account.SamAccountName);
        }

        return Task.FromResult(BrokerResponse.Ok(request.Id, new SecureAccountResult(account.Sid, account.SamAccountName)));
    }

    [LoggerMessage(EventId = 5201, Level = LogLevel.Critical, Message = "{Account} used a \"Wasn't me\" link from a security email: they say they didn't make a change to their account. SHIP signs them out everywhere and asks them to change their password. Check the account's recent activity.")]
    private static partial void LogSecured(ILogger logger, string account);

    [LoggerMessage(EventId = 5207, Level = LogLevel.Warning, Message = "The \"Wasn't me\" link of {Account} was used again moments after its first use (its first answer may not have reached the browser), so SHIP signs them out everywhere again.")]
    private static partial void LogRepeated(ILogger logger, string account);

    [LoggerMessage(EventId = 5202, Level = LogLevel.Warning, Message = "A \"Wasn't me\" link was refused: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string reason);
}
