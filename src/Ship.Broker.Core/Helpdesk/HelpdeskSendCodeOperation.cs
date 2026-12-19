using Microsoft.Extensions.Logging;
using Ship.Broker.Core.ContactVerification;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.Helpdesk;

/// <summary>
/// <see cref="HelpdeskOperations.SendCode"/>: emails a code to the user's recovery address (looked up by the broker, never
/// from the portal) for the caller to read back. The code only works for the helpdesk user who sent it. Sends count against
/// the helpdesk user's hourly checks and the account's own hourly mail budget.
/// </summary>
public sealed partial class HelpdeskSendCodeOperation(
    HelpdeskCallers callers, OneTimeCodeService codes, HelpdeskThrottle throttle, IBrokerMailer mailer, MailComposer composer, ILogger<HelpdeskSendCodeOperation> logger) : IBrokerOperation
{
    public const string CodePurpose = "helpdesk-caller";

    /// <summary>
    /// Whose code it is: one per helpdesk user and account, so one helpdesk user's code (or wrong tries) never touches
    /// another's for the same caller.
    /// </summary>
    public static string CodeKey(string targetSid, string helpdeskSid) => $"{targetSid}|{helpdeskSid}".ToUpperInvariant();

    public string Name => HelpdeskOperations.SendCode;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<HelpdeskUserRequest>(request, out var input))
        {
            return BrokerRequests.InvalidRequest(request);
        }

        const HelpdeskVerificationMethod method = HelpdeskVerificationMethod.EmailCode;
        var (context, refusal) = await callers.EnterAsync(request, input.Session, input.Target, method, counts: false, cancellationToken);
        if (context is null)
        {
            return refusal!;
        }

        var (helpdesk, policy, target) = context;
        if (!mailer.IsConfigured)
        {
            return callers.Failed(request, context, method, HelpdeskErrorCodes.MethodUnavailable, "Mail isn't set up, so SHIP can't send codes.", "mail isn't configured");
        }

        if (target.RecoveryEmail is not { } address)
        {
            return callers.Failed(request, context, method, HelpdeskErrorCodes.MethodUnavailable, "They have no recovery email on file.", "no recovery email on file");
        }

        var key = CodeKey(target.Sid, helpdesk.Account.Sid);
        if (codes.IsCoolingDown(CodePurpose, key))
        {
            return callers.Failed(request, context, method, BrokerErrorCodes.Throttled,
                "A code went out less than a minute ago. Give it a moment to arrive before sending another.", "a code was sent less than a minute ago");
        }

        if (!throttle.TryTake(
                (HelpdeskThrottle.ChecksKey(helpdesk.Account.Sid), policy.MaxVerificationsPerHour),
                (HelpdeskThrottle.MailKey(target.Sid), HelpdeskThrottle.MailsPerAccount)))
        {
            return callers.Failed(request, context, method, BrokerErrorCodes.Throttled,
                "Too many codes or checks for now. Try again later, or check them another way.", "the hourly limit of checks or of mails to this account was reached");
        }

        if (codes.Issue(CodePurpose, key) is not { } code)
        {
            return callers.Failed(request, context, method, BrokerErrorCodes.Throttled,
                "A code went out less than a minute ago. Give it a moment to arrive before sending another.", "a code was sent less than a minute ago");
        }

        var mail = HelpdeskMail.Code(composer, target.Account, address, code, helpdesk.Account.DisplayName);
        var name = helpdesk.Account.SamAccountName;
        var label = target.Label;
        _ = Task.Run(async () =>
        {
            try
            {
                await mailer.SendAsync(mail, CancellationToken.None);
            }
#pragma warning disable CA1031 // A background send has nobody to report to but the event log.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                codes.Revoke(CodePurpose, key, code);
                LogSendFailed(logger, ex, name, label);
            }
        }, CancellationToken.None);

        LogSent(logger, name, label);
        return BrokerResponse.Ok(request.Id, new HelpdeskCodeSent(ContactMail.Mask(address), OneTimeCodeService.CodeLength, OneTimeCodeService.Lifetime));
    }

    [LoggerMessage(EventId = 7565, Level = LogLevel.Information, Message = "Helpdesk {Helpdesk}: a code to check the caller was sent to the recovery email of {Target}.")]
    private static partial void LogSent(ILogger logger, string helpdesk, string target);

    [LoggerMessage(EventId = 7566, Level = LogLevel.Error, Message = "Helpdesk {Helpdesk}: sending the code to the recovery email of {Target} failed.")]
    private static partial void LogSendFailed(ILogger logger, Exception exception, string helpdesk, string target);
}
