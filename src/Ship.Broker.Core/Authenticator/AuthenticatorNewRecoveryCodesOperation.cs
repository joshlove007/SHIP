using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Authenticator;

/// <summary><see cref="AuthenticatorOperations.NewRecoveryCodes"/>: replaces the signed-in user's recovery codes; the old ones stop working.</summary>
public sealed partial class AuthenticatorNewRecoveryCodesOperation(
    AuthenticatorGate gate, Authenticators authenticators, ILogger<AuthenticatorNewRecoveryCodesOperation> logger) : IBrokerOperation
{
    public string Name => AuthenticatorOperations.NewRecoveryCodes;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<SessionRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (session, refusal) = await gate.EnterAsync(request, input, "new recovery codes", cancellationToken);
        if (session is null)
        {
            return refusal!;
        }

        var account = session.Account;
        if ((await authenticators.ReadAsync(account, cancellationToken)).Record is not { } current)
        {
            gate.Refused("new recovery codes", account, "no usable authenticator is set up");
            return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.NotSaved, "Set up your authenticator app first; recovery codes come with it.");
        }

        var (record, codes) = authenticators.WithNewCodes(account, current);
        AuthenticatorWriteOutcome outcome;
        try
        {
            outcome = await authenticators.SaveAsync(account, record, account, cancellationToken);
        }
        finally
        {
            // The new record shares the secret with the one read.
            current.Wipe();
        }

        if (outcome != AuthenticatorWriteOutcome.Written)
        {
            gate.Refused("new recovery codes", account, outcome == AuthenticatorWriteOutcome.Denied ? "the directory doesn't let the account or the broker write it" : "the store refused it");
            return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.NotSaved, "New recovery codes couldn't be saved. Ask your administrator to check the broker's event log.");
        }

        LogNewCodes(logger, account.SamAccountName, codes.Count);
        return BrokerResponse.Ok(request.Id, new AuthenticatorSaved(await gate.StatusAsync(session, cancellationToken), codes));
    }

    [LoggerMessage(EventId = 1205, Level = LogLevel.Information, Message = "{Account} created {Count} new recovery codes for their authenticator app; the old ones no longer work.")]
    private static partial void LogNewCodes(ILogger logger, string account, int count);
}
