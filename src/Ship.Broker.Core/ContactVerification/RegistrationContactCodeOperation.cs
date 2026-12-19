using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Registration;
using Ship.Channel;
using Ship.Core.Registration;

namespace Ship.Broker.Core.ContactVerification;

/// <summary>
/// <see cref="ContactVerificationOperations.SendRegistrationCode"/>: emails a code to the recovery email a registrant typed,
/// before any account exists. Once the address is valid, the answer and its timing are the same whether a code went out or
/// an hourly limit held it back, and the mail is sent in the background. Only asking again for the same address within a
/// minute, in the same browser session, is answered differently, based on that session's own requests alone.
/// </summary>
public sealed partial class RegistrationContactCodeOperation(
    RegistrationEmailGate gate,
    OneTimeCodeService codes,
    ContactCodeThrottle throttle,
    IBrokerMailer mailer,
    MailComposer composer,
    ILogger<RegistrationContactCodeOperation> logger) : IBrokerOperation
{
    public string Name => ContactVerificationOperations.SendRegistrationCode;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<RegistrationCodeRequest>(request, out var input) || input.Email is null ||
            !BrokerRequests.IsValidPortalSession(input.PortalSessionId))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (gate.RefuseIfUnavailable(request, out var settings) is { } unavailable)
        {
            return unavailable;
        }

        var address = input.Email.Trim();
        if (RegistrationForm.ValidateRecoveryEmail(address, settings.NormalizedUpnSuffix) is { } problem)
        {
            return BrokerResponse.Fail(request.Id, RegistrationErrorCodes.InvalidFields, problem);
        }

        if (!gate.TryBeginRequest(input.PortalSessionId, address))
        {
            return TooSoon(request);
        }

        var started = gate.Now();
        string? reason = null;
        IssuedCode? code = null;
        if (!throttle.TryReserve(
                (ContactCodeThrottle.AddressKey(address), ContactCodeThrottle.PerAddress),
                (ContactCodeThrottle.RegistrationKey, settings.MaxPerHour * RegistrationThrottle.AttemptsPerAllowedAccount)))
        {
            reason = "too many codes for this address, or for registration as a whole, in the last hour";
        }
        else if ((code = codes.Issue(RegistrationEmailGate.CodePurpose, RegistrationEmailGate.SessionKey(input.PortalSessionId), address)) is null)
        {
            reason = "too many codes are waiting to be used";
        }

        if (code is null)
        {
            LogNotSent(logger, reason!);
        }
        else
        {
            _ = SendInBackground(ContactMail.RegistrationCode(composer, address, code));
        }

        await gate.HoldUntilFloorAsync(started, cancellationToken);
        return BrokerResponse.Ok(request.Id, new ContactCodeSent(address, OneTimeCodeService.CodeLength, OneTimeCodeService.Lifetime));
    }

    private BrokerResponse TooSoon(BrokerRequest request)
    {
        LogNotSent(logger, "this browser session asked for a code for this address less than a minute ago");
        return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Throttled,
            "We sent a code to that address less than a minute ago. Check your inbox and spam folder, or wait a minute and ask again.");
    }

    // How long the mail server takes must not show in the answer, or it would tell a sent code from a held-back one.
    private Task SendInBackground(BrokerMail mail) =>
        Task.Run(async () =>
        {
            try
            {
                await mailer.SendAsync(mail, CancellationToken.None);
                LogSent(logger);
            }
#pragma warning disable CA1031 // A background send has nobody to report to but the event log.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                LogSendFailed(logger, ex);
            }
        });

    [LoggerMessage(EventId = 5111, Level = LogLevel.Information, Message = "A code to confirm a registrant's recovery email was sent.")]
    private static partial void LogSent(ILogger logger);

    [LoggerMessage(EventId = 5112, Level = LogLevel.Warning, Message = "No code sent to confirm a registrant's recovery email: {Reason}.")]
    private static partial void LogNotSent(ILogger logger, string reason);

    [LoggerMessage(EventId = 5113, Level = LogLevel.Error, Message = "Sending the code to confirm a registrant's recovery email failed.")]
    private static partial void LogSendFailed(ILogger logger, Exception exception);
}
