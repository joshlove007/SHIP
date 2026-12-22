using Microsoft.Extensions.Logging;
using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Broker.Core.ContactVerification;

/// <summary>
/// <see cref="ContactVerificationOperations.ConfirmRegistration"/>: checks the code sent to a registrant's recovery email and
/// hands out a proof for that address and portal session, which <c>registration.create</c> then requires. Every wrong
/// answer looks and takes the same.
/// </summary>
public sealed partial class RegistrationContactConfirmOperation(
    RegistrationEmailGate gate,
    OneTimeCodeService codes,
    RegistrationEmailProofs proofs,
    ITicketKey ticketKey,
    ILogger<RegistrationContactConfirmOperation> logger) : IBrokerOperation
{
    public const string InvalidCodeMessage = "That code didn't work. Check the latest email we sent, or ask for a new code.";

    public string Name => ContactVerificationOperations.ConfirmRegistration;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<RegistrationConfirmRequest>(request, out var input) || input.Email is null || input.Code is null ||
            input.Email.Length > 512 || !BrokerRequests.IsValidPortalSession(input.PortalSessionId))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        // A ticket key that can't be read (event 5233) fails the request here, before a code is used up, rather than when the
        // token it earns is signed.
        _ = ticketKey.Keys;

        if (gate.RefuseIfUnavailable(request, out _) is { } unavailable)
        {
            return unavailable;
        }

        var started = gate.Now();
        var address = input.Email.Trim();
        if (address.Length == 0 ||
            codes.Verify(RegistrationEmailGate.CodePurpose, RegistrationEmailGate.SessionKey(input.PortalSessionId), input.Code, address) != CodeCheckOutcome.Accepted)
        {
            LogRefused(logger);
            await gate.HoldUntilFloorAsync(started, cancellationToken);
            return BrokerResponse.Fail(request.Id, ContactVerificationErrorCodes.InvalidCode, InvalidCodeMessage);
        }

        var (proof, expiresAt) = proofs.Issue(input.PortalSessionId, address);
        LogConfirmed(logger);
        return BrokerResponse.Ok(request.Id, new RegistrationEmailProof(proof, expiresAt));
    }

    [LoggerMessage(EventId = 5114, Level = LogLevel.Information, Message = "A registrant confirmed their recovery email with a code.")]
    private static partial void LogConfirmed(ILogger logger);

    [LoggerMessage(EventId = 5115, Level = LogLevel.Warning, Message = "Confirming a registrant's recovery email refused: wrong, expired or used-up code, or a code for another address or browser session.")]
    private static partial void LogRefused(ILogger logger);
}
