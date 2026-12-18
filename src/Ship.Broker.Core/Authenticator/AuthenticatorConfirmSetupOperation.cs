using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// <see cref="AuthenticatorOperations.ConfirmSetup"/>: once a code from the app matches the secret being set up, stores it
/// (replacing any earlier authenticator) with new recovery codes, which are returned this once.
/// </summary>
public sealed partial class AuthenticatorConfirmSetupOperation(
    AuthenticatorGate gate, Authenticators authenticators, PendingSetups setups, AuthenticatorThrottle throttle, ILogger<AuthenticatorConfirmSetupOperation> logger) : IBrokerOperation
{
    public string Name => AuthenticatorOperations.ConfirmSetup;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AuthenticatorConfirmRequest>(request, out var input) || input.Code is not { Length: <= 64 })
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (session, refusal) = await gate.EnterAsync(request, input.Session, "confirm set-up", cancellationToken);
        if (session is null)
        {
            return refusal!;
        }

        var account = session.Account;
        var portalSessionId = input.Session.PortalSessionId;
        if (setups.Find(portalSessionId, account.Sid) is not { } secret)
        {
            gate.Refused("confirm set-up", account, "no set-up in progress (expired or never started)");
            return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.SetupExpired, "That set-up has expired. Start again to get a new QR code.");
        }

        if (authenticators.CheckCode(account, secret, input.Code) != AuthenticatorCheck.Code)
        {
            gate.Refused("confirm set-up", account, "the code doesn't match the new secret");
            return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.InvalidCode,
                "That code didn't match. Check that the time on your phone is right, and enter the newest code from the app.");
        }

        var (record, codes) = authenticators.Create(account, secret);
        var outcome = await authenticators.SaveAsync(account, record, account, cancellationToken);
        record.Wipe();
        if (outcome != AuthenticatorWriteOutcome.Written)
        {
            gate.Refused("confirm set-up", account, outcome == AuthenticatorWriteOutcome.Denied ? "the directory doesn't let the account or the broker write it" : "the store refused it");
            return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.NotSaved, "Your authenticator app couldn't be saved. Ask your administrator to check the broker's event log.");
        }

        setups.Remove(portalSessionId, account.Sid);
        throttle.Reset(AuthenticatorUse.SignIn, account.Sid);
        throttle.Reset(AuthenticatorUse.Recovery, account.Sid);
        LogSetUp(logger, account.SamAccountName, authenticators.Policy.Storage, record.Format);
        return BrokerResponse.Ok(request.Id, new AuthenticatorSaved(await gate.StatusAsync(session, cancellationToken), codes));
    }

    [LoggerMessage(EventId = 1203, Level = LogLevel.Information, Message = "{Account} set up an authenticator app (stored in {Storage}, {Format} format).")]
    private static partial void LogSetUp(ILogger logger, string account, AuthenticatorStorage storage, OtpFormat format);
}
