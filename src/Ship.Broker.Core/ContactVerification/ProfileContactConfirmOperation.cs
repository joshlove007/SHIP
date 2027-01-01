using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.OneTimeCodes;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Profile;
using Ship.Broker.Core.Sessions;
using Ship.Channel;
using Ship.Core.Profile;

namespace Ship.Broker.Core.ContactVerification;

/// <summary>
/// <see cref="ContactVerificationOperations.ConfirmProfile"/>: checks the code sent by <see cref="ProfileContactCodeOperation"/>
/// for this account, attribute and address, then saves the address the same way any profile change is saved.
/// </summary>
public sealed partial class ProfileContactConfirmOperation(
    SessionResolver sessions,
    IOptionsMonitor<ProfilePolicy> policy,
    OneTimeCodeService codes,
    ProfileWriter writer,
    RecoveryEmailNotice notice,
    SecurityNotices notices,
    TimeProvider timeProvider,
    ILogger<ProfileContactConfirmOperation> logger) : IDirectoryWriteOperation
{
    public const string InvalidCodeMessage = "That code didn't work. Check the latest email we sent, or ask for a new code.";

    public string Name => ContactVerificationOperations.ConfirmProfile;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<ContactConfirmRequest>(request, out var input) || input.Value is null || input.Code is null ||
            ProfileContact.Field(input.Attribute) is not { } field)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        if (await sessions.ResolveSessionAsync(input.Session, cancellationToken) is not { } session)
        {
            return SessionResolver.InvalidSession(request);
        }

        var account = session.Account;
        // The same flow that sent the code.
        Sessions.ConfirmFlow.Join($"contact:{input.Attribute}:{input.Value}");

        if (ProfileRecovery.RefuseStale(request, session, policy.CurrentValue, timeProvider, logger) is { } stale)
        {
            return stale;
        }

        if (ProfileContact.Check(request, policy.CurrentValue, field, input.Value, account) is { } refusal)
        {
            LogRefused(logger, account.SamAccountName, refusal.ErrorCode == ProfileErrorCodes.NotEditable ? "the attribute isn't editable" : "the address isn't valid");
            return refusal;
        }

        var address = ProfileContact.Address(field, input.Value, account);
        if (codes.Verify(ProfileContact.Purpose(field), account.Sid, input.Code, address) != CodeCheckOutcome.Accepted)
        {
            LogRefused(logger, account.SamAccountName, "wrong, expired or used-up code, or a code for another address");
            return BrokerResponse.Fail(request.Id, ContactVerificationErrorCodes.InvalidCode, InvalidCodeMessage);
        }

        var previous = await notice.ReadPreviousAsync(account, cancellationToken);
        AttributeChange[] changes = [new(field.Attribute, Text: address)];
        var written = await writer.WriteAsync(account, changes, cancellationToken);
        var outcome = written.Outcome;
        if (outcome == ProfileWriteOutcome.Written)
        {
            LogConfirmed(logger, account.SamAccountName, field.Attribute);
        }

        if (written.Written.Contains(field.Attribute, StringComparer.OrdinalIgnoreCase))
        {
            notice.AfterWrite(account, previous, address);
        }

        notices.ContactChanged(account, request, written.Written);

        if (outcome == ProfileWriteOutcome.Written)
        {
            session.Ticket.Use?.Finish();
        }

        return ProfileResponses.From(request, outcome, changes);
    }

    [LoggerMessage(EventId = 5104, Level = LogLevel.Information, Message = "{Account} confirmed a new {Attribute} with a code, and it was saved.")]
    private static partial void LogConfirmed(ILogger logger, string account, string attribute);

    [LoggerMessage(EventId = 5105, Level = LogLevel.Warning, Message = "Confirming a new recovery email refused for {Account}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string account, string reason);
}
