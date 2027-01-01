using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Profile;
using Ship.Broker.Core.Sessions;
using Ship.Channel;
using Ship.Core.Profile;

namespace Ship.Broker.Core.ContactVerification;

/// <summary>
/// <see cref="ContactVerificationOperations.SendProfileCode"/>: emails a code to the new recovery email a signed-in user
/// typed. Nothing is written yet; <see cref="ProfileContactConfirmOperation"/> saves the address once the code comes back.
/// </summary>
public sealed partial class ProfileContactCodeOperation(
    SessionResolver sessions,
    IOptionsMonitor<ProfilePolicy> policy,
    OneTimeCodeService codes,
    ContactCodeThrottle throttle,
    IBrokerMailer mailer,
    MailComposer composer,
    TimeProvider timeProvider,
    ILogger<ProfileContactCodeOperation> logger) : IBrokerOperation
{
    public string Name => ContactVerificationOperations.SendProfileCode;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<ContactCodeRequest>(request, out var input) || input.Value is null ||
            ProfileContact.Field(input.Attribute) is not { } field)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (await sessions.ResolveSessionAsync(input.Session, cancellationToken) is not { } session)
        {
            return SessionResolver.InvalidSession(request);
        }

        var account = session.Account;
        // One confirm covers sending the code and entering it.
        Sessions.ConfirmFlow.Join($"contact:{input.Attribute}:{input.Value}");

        if (ProfileRecovery.RefuseStale(request, session, policy.CurrentValue, timeProvider, logger) is { } stale)
        {
            return stale;
        }

        if (ProfileContact.Check(request, policy.CurrentValue, field, input.Value, account) is { } refusal)
        {
            LogNotSent(logger, account.SamAccountName, refusal.ErrorCode == ProfileErrorCodes.NotEditable ? "the attribute isn't editable" : "the address isn't valid");
            return refusal;
        }

        var address = ProfileContact.Address(field, input.Value, account);
        if (!mailer.IsConfigured)
        {
            LogNotSent(logger, account.SamAccountName, "mail isn't configured on the broker");
            return BrokerResponse.Fail(request.Id, ContactVerificationErrorCodes.Unavailable,
                "Email can't be sent right now, so a new recovery email can't be confirmed. Try again later, or ask an administrator.");
        }

        // A resend that's too soon is refused before it can use up the hourly budgets.
        var purpose = ProfileContact.Purpose(field);
        if (codes.IsCoolingDown(purpose, account.Sid, address))
        {
            return TooSoon(request, account);
        }

        if (!throttle.TryReserve(
                (ContactCodeThrottle.AccountKey(account.Sid), ContactCodeThrottle.PerAccount),
                (ContactCodeThrottle.AddressKey(address), ContactCodeThrottle.PerAddress)))
        {
            LogNotSent(logger, account.SamAccountName, "too many codes for this account or address in the last hour");
            return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Throttled, "Too many codes were sent in the last hour. Try again later.");
        }

        if (codes.Issue(purpose, account.Sid, address) is not { } code)
        {
            return TooSoon(request, account);
        }

        try
        {
            await mailer.SendAsync(ContactMail.ProfileCode(composer, account, address, code), cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Only this send's code: another request may have issued (and delivered) a newer one meanwhile.
            codes.Revoke(purpose, account.Sid, code);
            LogSendFailed(logger, ex, account.SamAccountName);
            return BrokerResponse.Fail(request.Id, ContactVerificationErrorCodes.SendFailed,
                "We couldn't send a code to that address. Check it and try again.");
        }

        LogSent(logger, account.SamAccountName, field.Attribute);
        return BrokerResponse.Ok(request.Id, new ContactCodeSent(address, OneTimeCodeService.CodeLength, OneTimeCodeService.Lifetime));
    }

    private BrokerResponse TooSoon(BrokerRequest request, DirectoryAccount account)
    {
        LogNotSent(logger, account.SamAccountName, "a code for this address was sent less than a minute ago");
        return BrokerResponse.Fail(request.Id, BrokerErrorCodes.Throttled,
            "We sent you a code less than a minute ago. Check your inbox and spam folder, or wait a minute and ask again.");
    }

    [LoggerMessage(EventId = 5101, Level = LogLevel.Information, Message = "A code to confirm a new {Attribute} was sent for {Account}.")]
    private static partial void LogSent(ILogger logger, string account, string attribute);

    [LoggerMessage(EventId = 5102, Level = LogLevel.Warning, Message = "Code to confirm a new recovery email refused for {Account}: {Reason}.")]
    private static partial void LogNotSent(ILogger logger, string account, string reason);

    [LoggerMessage(EventId = 5103, Level = LogLevel.Error, Message = "Sending the code to confirm a new recovery email of {Account} failed.")]
    private static partial void LogSendFailed(ILogger logger, Exception exception, string account);
}
