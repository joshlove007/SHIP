using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// <see cref="AuthenticatorOperations.ConfirmSetup"/>: once a code from the app matches the secret being set up, stores it
/// (replacing the authenticator stored when the set-up began, if any) with new recovery codes, which are returned this once.
/// When the stored one changed meanwhile (set up, replaced or removed from another browser), it's refused: start again.
/// </summary>
public sealed partial class AuthenticatorConfirmSetupOperation(
    AuthenticatorGate gate,
    Authenticators authenticators,
    PendingSetups setups,
    SignInChallenges challenges,
    AuthenticatorThrottle throttle,
    SecurityNotices notices,
    ILogger<AuthenticatorConfirmSetupOperation> logger) : IDirectoryWriteOperation
{
    public string Name => AuthenticatorOperations.ConfirmSetup;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AuthenticatorConfirmRequest>(request, out var input) || input.Code is not { Length: <= 64 })
        {
            return BrokerRequests.InvalidRequest(request);
        }

        Sessions.ConfirmFlow.Join("authenticator-setup");

        var (session, refusal) = await gate.EnterAsync(request, input.Session, "confirm set-up", cancellationToken);
        if (session is null)
        {
            return refusal!;
        }

        var account = session.Account;
        var portalSessionId = input.Session.PortalSessionId;
        if (setups.Find(portalSessionId, account.Sid) is not { } lease)
        {
            gate.Refused("confirm set-up", account, "no set-up in progress (expired or never started)");
            return SetupExpired(request);
        }

        AuthenticatorRecord record;
        IReadOnlyList<string> codes;
        try
        {
            if (authenticators.CheckCode(account, lease.Secret, input.Code) != AuthenticatorCheck.Code)
            {
                gate.Refused("confirm set-up", account, "the code doesn't match the new secret");
                return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.InvalidCode,
                    "That code didn't match. Check that the time on your phone is right, and enter the newest code from the app.");
            }

            (record, codes) = authenticators.Create(account, lease.Secret);
        }
        finally
        {
            lease.Wipe();
        }

        var outcome = await authenticators.SaveIfUnchangedAsync(account, record, account, lease.Replaces, cancellationToken);
        record.Wipe();
        if (outcome is null)
        {
            setups.Remove(portalSessionId, account.Sid, lease);
            gate.Refused("confirm set-up", account, "the stored authenticator changed since the set-up began");
            return SetupExpired(request);
        }

        if (outcome != AuthenticatorWriteOutcome.Written)
        {
            gate.Refused("confirm set-up", account, outcome == AuthenticatorWriteOutcome.Denied ? "the directory doesn't let the account or the broker write it" : "the store refused it");
            return BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.NotSaved, "Your authenticator app couldn't be saved. Try again, or ask your administrator for help.");
        }

        setups.Remove(portalSessionId, account.Sid, lease);
        setups.RemoveAll(account.Sid);
        challenges.ForgetSetupsFor(account.Sid);
        throttle.Reset(AuthenticatorUse.SignIn, account.Sid);
        throttle.Reset(AuthenticatorUse.Recovery, account.Sid);
        LogSetUp(logger, account.SamAccountName, authenticators.Policy.Storage, record.Format);
        notices.ByOwner(SecurityEvent.AuthenticatorAdded, account, request);
        session.Ticket.Use?.Finish();
        return BrokerResponse.Ok(request.Id, new AuthenticatorSaved(await gate.StatusAsync(session, cancellationToken), codes));
    }

    private static BrokerResponse SetupExpired(BrokerRequest request) =>
        BrokerResponse.Fail(request.Id, AuthenticatorErrorCodes.SetupExpired, "That set-up has expired. Start again to get a new QR code.");

    [LoggerMessage(EventId = 1203, Level = LogLevel.Information, Message = "{Account} set up an authenticator app (stored in {Storage}, {Format} format).")]
    private static partial void LogSetUp(ILogger logger, string account, AuthenticatorStorage storage, OtpFormat format);
}
