using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// <see cref="AuthenticatorOperations.Remove"/>: removes the signed-in user's authenticator and recovery codes. Refused when
/// the policy requires one for them; they can set up a new one instead, which replaces it.
/// </summary>
public sealed partial class AuthenticatorRemoveOperation(
    AuthenticatorGate gate, Authenticators authenticators, AuthenticatorRequirement requirement, SecurityNotices notices, ILogger<AuthenticatorRemoveOperation> logger) : IBrokerOperation
{
    public string Name => AuthenticatorOperations.Remove;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (session, refusal) = await gate.EnterAsync(request, input, "remove", cancellationToken);
        if (session is null)
        {
            return refusal!;
        }

        var account = session.Account;
        if (await requirement.IsRequiredAsync(account, cancellationToken))
        {
            gate.Refused("remove", account, "the policy requires an authenticator for this account");
            return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.Required,
                "Your organization requires an authenticator app for your account. Set up a new one instead; it replaces this one.");
        }

        if (await authenticators.ClearAsync(account, account, cancellationToken) is var outcome && outcome != AuthenticatorWriteOutcome.Written)
        {
            gate.Refused("remove", account, outcome == AuthenticatorWriteOutcome.Denied ? "the directory doesn't let the account or the broker write it" : "the store refused it");
            return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.NotSaved, "Your authenticator app couldn't be removed. Ask your administrator to check the broker's event log.");
        }

        LogRemoved(logger, account.SamAccountName);
        notices.ByOwner(SecurityEvent.AuthenticatorRemoved, account, request);
        return BrokerResponse.Ok(request.Id, await gate.StatusAsync(session, cancellationToken));
    }

    [LoggerMessage(EventId = 1204, Level = LogLevel.Information, Message = "{Account} removed their authenticator app.")]
    private static partial void LogRemoved(ILogger logger, string account);
}
